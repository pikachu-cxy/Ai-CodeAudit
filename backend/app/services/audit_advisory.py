"""Advisory review of persisted records. No tools or mutations of findings."""
import json
from dataclasses import asdict

from sqlalchemy import select

from app.models import AgentDefinition, AuditEvidence, AuditFact, AuditTask, Finding
from app.services.deep_audit_budget import BudgetPolicy
from app.services.deep_audit_lineup import freeze_role
from app.services.llm_provider import chat_completion_with_usage
from app.services.tool_log_redaction import redact_text


async def resolve_stages(db, options, policy, configured):
    stages = {}
    for role in ("reviewer", "reporter"):
        slug = getattr(options, role + "_slug", None)
        if not slug:
            continue
        row = await db.scalar(select(AgentDefinition).where(AgentDefinition.slug == slug))
        if not configured or not row or not row.enabled or row.role != role:
            raise ValueError(f"请检查模型和 {role} 角色是否可用")
        stages[role] = asdict(freeze_role(row, policy))
    return stages


async def summarize(db, run, stages, ledger, check):
    rows = (await db.execute(select(AuditFact.id, AuditFact.summary, Finding.id,
        Finding.review_status, AuditEvidence.file_path, AuditEvidence.line_start,
        AuditEvidence.line_end).join(Finding, Finding.id == AuditFact.finding_id)
        .join(AuditEvidence, AuditEvidence.fact_id == AuditFact.id)
        .where(AuditFact.run_id == run.id).order_by(AuditFact.id, AuditEvidence.id).limit(81))).all()
    records = [{"fact": f, "summary": redact_text(s)[:250], "finding": n, "status": status.value,
                "path": path, "start": start, "end": end} for f, s, n, status, path, start, end in rows[:80]]
    tasks = (await db.execute(select(AuditTask.id, AuditTask.status, AuditTask.budget_usage)
                              .where(AuditTask.run_id == run.id))).all()
    output = {"evidence_rows": len(records), "truncated": len(rows) > 80,
              "tasks": [{"id": t.id, "status": t.status,
                         "coverage": json.loads(t.budget_usage or "{}").get("coverage", "unknown")} for t in tasks]}
    for role, spec in stages.items():
        check()
        if not records:
            output[role] = {"status": "skipped", "text": "无已关联证据"}
            continue
        purpose = ("核对摘要与证据索引，列出材料缺口。不得作出确认结论。" if role == "reviewer"
                   else "按已有人工状态汇总记录，区分待审和确认，注明未覆盖项。")
        messages = [{"role": "system", "content": purpose + "只使用提供的记录，禁止调用工具。仅输出 JSON 对象，text 为建议，facts 为引用的整数事实编号数组。"},
                    {"role": "user", "content": json.dumps({"instructions": spec["system_prompt"],
                        "records": records, "prior": output}, ensure_ascii=False)}]
        handle = ledger.handle(role + ":" + spec["slug"], BudgetPolicy(**spec["policy"]))
        try:
            text = await handle.call_model(chat_completion_with_usage, messages, check=check,
                persist=lambda: handle.checkpoint(db, run), task=spec["model_task"],
                model=spec["model_override"], temperature=0, timeout=60)
            result = json.loads(text)
            refs = result["facts"]
            if (not isinstance(refs, list) or not 1 <= len(refs) <= 80
                    or any(type(n) is not int or n not in {r["fact"] for r in records} for n in refs)
                    or not isinstance(result["text"], str) or not result["text"].strip()):
                raise ValueError("invalid advisory")
            output[role] = {"status": "completed", "facts": refs, "text": redact_text(result["text"])[:3000]}
        except Exception as exc:
            check()
            output[role] = {"status": "failed", "text": type(exc).__name__}
    return output
