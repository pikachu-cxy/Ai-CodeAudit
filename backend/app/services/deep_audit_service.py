"""Deep Audit V1 scheduler: one Planner and up to three serial Workers.

This is an ADDITIONAL, opt-in execution mode. It never replaces or calls the
existing ``run_llm_audit_pipeline`` / ``run_scan_pipeline`` chains, and it does
not modify ScanTask status, so existing scanners, LLM audit, conversation,
review and reporting keep working exactly as before.
"""
from __future__ import annotations

import asyncio
import json
import logging
from pathlib import Path
from dataclasses import asdict, dataclass, field, replace
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.services import asset_graph_service as assets, audit_workflow as workflow, audit_advisory
from app.database import async_session
from app.models import (
    AgentDefinition, AuditFact, AuditRun, AuditRunStatus, AuditTask, AuditTaskStatus,
    Finding, ScanTask, ScanStatus,
)
from app.services import blackboard_service as bb
from app.services.deep_audit_budget import (
    get_fee_settings,
    BudgetExceeded, BudgetLedger, BudgetPolicy, RoleBudgetExceeded, TaskBudgetExceeded,
)
from app.services.deep_audit_guards import ReadOnlyRepository, RepositoryChanged, ToolPolicyError, relative_path
from app.services.deep_audit_lineup import RoleConfig, assign_workers, builtin_worker, freeze_role, resolve_lineup
from app.services.deep_audit_model_planner import generate_plan
from app.services.deep_audit_planner import AuditScope, PlannerInput
from app.services.deep_audit_worker import log_event, run_worker_task
from app.services.endpoint_discovery_service import list_endpoints_summary
from app.services.llm_provider import is_llm_configured, resolve_model

logger = logging.getLogger(__name__)

_active_runs: dict[int, asyncio.Task] = {}
_cancel_requested: set[int] = set()
_dispatch_lock = asyncio.Lock()


class DeepAuditCancelled(Exception):
    """Cooperative cancellation; already committed facts are kept."""


@dataclass
class DeepAuditStartOptions:
    scan_id: int
    agent_slug: str | None = None
    focus: list[str] = field(default_factory=list)
    path_prefixes: list[str] = field(default_factory=list)
    max_tasks: int | None = None
    planner_slug: str | None = None
    worker_slugs: list[str] | None = None
    audit_config: dict | None = None
    plan_id: str | None = None
    reviewer_slug: str | None = None
    reporter_slug: str | None = None
    audit_skills: list[dict] = field(default_factory=list)
    skill_profile: str = "balanced"
    skill_budget: dict | None = None


def request_cancel(run_id: int) -> None:
    if is_active(run_id):
        _cancel_requested.add(run_id)


def clear_cancel(run_id: int) -> None:
    _cancel_requested.discard(run_id)


def check_cancel(run_id: int) -> None:
    if run_id in _cancel_requested:
        raise DeepAuditCancelled("用户已取消 Deep Audit 运行")


def is_active(run_id: int) -> bool:
    task = _active_runs.get(run_id)
    return task is not None and not task.done()


def _loads(value: str | None, fallback: Any) -> Any:
    try:
        return json.loads(value or "")
    except (json.JSONDecodeError, TypeError):
        return fallback


def _project_root(scan: ScanTask, *, automatic=False) -> Path:
    root = Path(scan.project_path).resolve()
    managed_roots = (settings.repos_dir.resolve(), settings.uploads_dir.resolve())
    if not any(parent in root.parents for parent in managed_roots) or not root.is_dir():
        raise ToolPolicyError("扫描源码必须位于平台管理的仓库或上传目录")
    if not automatic and scan.status not in (ScanStatus.PENDING, ScanStatus.COMPLETED, ScanStatus.FAILED):
        raise ValueError("扫描正在执行，请等待完成后再启动 AI 审计")
    return root


async def _repository(scan: ScanTask, scope: AuditScope, ledger: BudgetLedger, check=None, *, automatic=False) -> ReadOnlyRepository:
    def checkpoint():
        ledger.check_time()
        if check:
            check()

    return await asyncio.wait_for(
        asyncio.to_thread(
            ReadOnlyRepository, _project_root(scan, automatic=automatic), ledger.policy,
            prefixes=scope.path_prefixes, check=checkpoint,
        ),
        timeout=ledger.remaining_seconds(),
    )


def _relative_files(repo: ReadOnlyRepository) -> tuple[str, ...]:
    return tuple(path.relative_to(repo.root).as_posix() for path in repo.files)


async def _endpoints(repo: ReadOnlyRepository, ledger: BudgetLedger, check=None) -> list[dict]:
    def checkpoint():
        ledger.check_time()
        if check:
            check()

    return await asyncio.wait_for(
        asyncio.to_thread(
            list_endpoints_summary, repo.root, limit=40, source_files=repo.files,
            read_source=repo.read_source, cancel_check=checkpoint,
        ),
        timeout=ledger.remaining_seconds(),
    )


async def _sast_context(db: AsyncSession, scan_id: int) -> list[dict]:
    from app.models import FindingCategory

    rows = (await db.scalars(
        select(Finding)
        .where(
            Finding.scan_id == scan_id, Finding.category == FindingCategory.SAST,
            Finding.tool.notin_(["deep_audit", "llm"]),
        )
        .order_by(Finding.id.desc())
        .limit(60)
    )).all()
    return [
        {"file_path": row.file_path, "rule_id": row.rule_id, "severity": row.severity.value,
         "message": row.message, "tool": row.tool}
        for row in rows
    ]


async def _previous_context(db: AsyncSession, scan_id: int, current_run_id: int, revision: str) -> tuple[list[dict], set[str]]:
    fact_rows = (
        await db.execute(
            select(AuditFact)
            .join(AuditRun, AuditFact.run_id == AuditRun.id)
            .where(AuditRun.scan_id == scan_id, AuditRun.repository_revision == revision)
            .order_by(AuditFact.id.desc())
            .limit(120)
        )
    ).scalars().all()
    facts = [
        {"id": row.id, "summary": row.summary, "metadata": _loads(row.metadata_json, {})}
        for row in fact_rows
    ]
    task_rows = (
        await db.execute(
            select(AuditTask.fingerprint, AuditTask.budget_usage)
            .join(AuditRun, AuditTask.run_id == AuditRun.id)
            .where(
                AuditRun.scan_id == scan_id,
                AuditRun.id != current_run_id,
                AuditRun.repository_revision == revision,
                AuditTask.status == AuditTaskStatus.COMPLETED.value,
            )
        )
    ).all()
    return facts, {fp for fp, usage in task_rows
                   if _loads(usage, {}).get('coverage') in ('covered', 'deterministic_verified')}


def configured_policy(policy, options):
    limits = getattr(options, "skill_budget", None) or {}
    return replace(policy, max_llm_rounds=min(policy.max_llm_rounds, limits.get("max_iterations", policy.max_llm_rounds)),
                   max_seconds=min(policy.max_seconds, limits.get("timeout_seconds", policy.max_seconds)))


async def start_deep_audit(db: AsyncSession, options: DeepAuditStartOptions) -> AuditRun:
    """Validate inputs, create the run row, and schedule execution in background."""
    scan = await db.get(ScanTask, options.scan_id)
    if scan is None:
        raise ValueError(f"扫描不存在: {options.scan_id}")
    if scan.scan_kind == "retest":
        raise ValueError("复测仅支持核实历史结果")
    automatic = (options.audit_config or {}).get("trigger") == "automatic"
    if not automatic and scan.status in (ScanStatus.SCANNING, ScanStatus.CLONING, ScanStatus.LLM_AUDITING, ScanStatus.ANALYZING):
        raise ValueError(workflow.CONFLICT)
    planner_row, worker_rows = await resolve_lineup(db, options.planner_slug, options.worker_slugs, options.agent_slug)
    policy = await BudgetPolicy.for_new_run(db)
    policy = configured_policy(policy, options)
    if options.agent_slug:
        policy = policy.constrained_by(worker_rows[0])
    planner = freeze_role(planner_row, policy) if planner_row else None
    workers = [freeze_role(row, policy) for row in worker_rows] or [builtin_worker(policy)]
    use_llm = is_llm_configured()
    if options.audit_skills:
        if not use_llm:
            raise ValueError("Skill 审计需要先配置 LLM API Key")
        bindings = {}
        workers = []
        for index, skill in enumerate(options.audit_skills):
            role = freeze_role(worker_rows[index % len(worker_rows)], policy) if worker_rows else None
            key = f"skill-{index}"
            bindings[key] = role.slug if role else key
            workers.append(RoleConfig(
                slug=key, model_task=role.model_task if role else "agent",
                model_override=role.model_override if role else resolve_model("agent"),
                system_prompt=role.system_prompt if role else "", specialties=[],
                policy=role.policy if role else policy.to_dict()))
        if len(workers) > policy.max_tasks:
            raise ValueError("所选 Skill 数量超过当前任务预算")
    stages = await audit_advisory.resolve_stages(db, options, policy, use_llm)
    scope = AuditScope(
        focus=tuple(options.focus),
        path_prefixes=tuple(relative_path(path) for path in options.path_prefixes),
        max_tasks=options.max_tasks or policy.max_tasks,
    ).normalised(policy.max_tasks)
    ledger = BudgetLedger(policy)
    await db.commit()
    try:
        repo = await _repository(scan, scope, ledger, automatic=automatic)
    except (TimeoutError, BudgetExceeded) as exc:
        raise ToolPolicyError("建立只读源码清单超时") from exc
    concurrency = min(len(set(bindings.values())) if options.audit_skills else len(workers), max(1, min(2, settings.deep_audit_task_concurrency)))
    if options.plan_id:
        if options.audit_skills:
            raise ValueError("Skill 模式不接受普通计划")
        preview = await workflow.read_plan(db, options.plan_id, scan.id, repo.revision,
            workflow.signature(scope, planner, workers, policy, use_llm, stages))
        ledger = BudgetLedger.restore(policy, preview["usage"])
    fees = await get_fee_settings(db)
    config_snapshot = {
        "fees": fees.model_dump() if fees else {"mode": "unlimited"},
        "audit_config": options.audit_config,
        "limit_task_share": True, "workflow_version": 3, "plan_id": options.plan_id, "stages": stages,
        "mode": "deep_audit_v1",
        "planner": "uploaded_skill" if options.audit_skills else "agent_llm" if planner else "deterministic_v1",
        "worker_count": len(workers),
        "parallel_workers": concurrency == 2,
        "task_concurrency_limit": concurrency,
        "lineup": {"planner": asdict(planner) if planner else None, "workers": [asdict(worker) for worker in workers]},
        "worker_mode": "llm" if use_llm else "deterministic_fallback",
        "llm_configured": use_llm,
        "agent_definition_id": worker_rows[0].id if worker_rows else None,
        "agent_role": "worker" if worker_rows else "built-in",
        "policy": policy.to_dict(),
        "mcp_tools_granted": False,
        "skills_granted": False,
    }
    if options.audit_skills:
        config_snapshot.update(mode="skill_audit", skills_granted=True, bindings=bindings,
            skill_methods={f"skill-{i}": item["instructions"] for i, item in enumerate(options.audit_skills)}, profile=options.skill_profile,
            skills=[{key: skill[key] for key in ("id", "version", "name", "sha256", "manifest")}
                    for skill in options.audit_skills])
    async with _dispatch_lock:
        active_ids = [run_id for run_id in _active_runs if is_active(run_id)]
        if active_ids and await db.scalar(
            select(AuditRun.id).where(AuditRun.id.in_(active_ids), AuditRun.scan_id == scan.id).limit(1)
        ):
            raise ValueError("该扫描已有 Deep Audit 运行正在执行中")
        try:
            graph = await assets.ensure_snapshot(db, scan, repo, scope.path_prefixes, ledger)
        except (TimeoutError, BudgetExceeded) as exc:
            raise ToolPolicyError("建立资产图超时") from exc
        config_snapshot["asset_graph_id"] = graph.id
        owner = await workflow.claim(db, scan.id, config_snapshot["mode"], from_pipeline=automatic)
        run = await bb.create_run(
            db, options.scan_id,
            config_snapshot=config_snapshot,
            scope=scope.to_dict(),
            agent_slug="skill-audit" if options.audit_skills else workers[0].slug,
            agent_definition_id=worker_rows[0].id if worker_rows else None,
            revision=repo.revision, lease_owner=owner,
        )
        await bb.update_run(db, run, budget_usage=ledger.snapshot())
        coro = workflow.supervise(async_session, owner,
            execute_run(run.id, use_llm=use_llm, repo=repo), lambda: request_cancel(run.id))
        task = asyncio.create_task(coro, name=f"deep-audit-run-{run.id}")
        _active_runs[run.id] = task

        def _clear(done: asyncio.Task) -> None:
            if _active_runs.get(run.id) is done:
                _active_runs.pop(run.id, None)
                clear_cancel(run.id)

        task.add_done_callback(_clear)
    await asyncio.sleep(0)
    return run


async def execute_run(run_id: int, *, use_llm: bool = False, repo: ReadOnlyRepository | None = None) -> None:
    """Full run lifecycle; keep the run row consistent on unexpected failures."""
    try:
        await _execute_run_inner(run_id, use_llm=use_llm, repo=repo)
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        logger.error("Deep Audit run %s stopped: %s", run_id, type(exc).__name__)
        async with async_session() as db:
            run = await bb.get_run(db, run_id)
            if run is not None and run.status not in (
                AuditRunStatus.COMPLETED.value, AuditRunStatus.CANCELLED.value
            ):
                await bb.update_run(
                    db, run, status=(AuditRunStatus.CANCELLED.value if isinstance(exc, DeepAuditCancelled)
                                     else AuditRunStatus.FAILED.value),
                    error_message=str(exc) if isinstance(exc, (BudgetExceeded, ToolPolicyError, DeepAuditCancelled))
                    else f"运行异常：{type(exc).__name__}",
                    finished=True,
                )


async def _execute_run_inner(run_id: int, *, use_llm: bool = False, repo: ReadOnlyRepository | None = None) -> None:
    """Every committed fact survives any early exit of this function."""
    async with async_session() as db:
        run = await bb.get_run(db, run_id)
        if run is None:
            return
        scan = await db.get(ScanTask, run.scan_id)
        if scan is None:
            await bb.update_run(
                db, run, status=AuditRunStatus.FAILED.value,
                error_message="扫描记录已不存在", finished=True,
            )
            return
        config = _loads(run.config_snapshot, {})
        automatic = (config.get("audit_config") or {}).get("trigger") == "automatic"
        lineup = config.get("lineup")
        legacy_agent = None
        planner = None
        workers = {}
        if lineup is not None:
            if lineup["planner"]:
                planner = RoleConfig(**lineup["planner"])
            workers = {role["slug"]: RoleConfig(**role) for role in lineup["workers"]}
        elif run.agent_definition_id:
            legacy_agent = await db.get(AgentDefinition, run.agent_definition_id)
            if legacy_agent is None or not legacy_agent.enabled:
                raise ToolPolicyError("选定的 AgentDefinition 已停用或删除")
        try:
            policy = BudgetPolicy(**(config.get("policy") or BudgetPolicy.from_settings().to_dict()))
        except (ToolPolicyError, TypeError, ValueError) as exc:
            await bb.update_run(
                db, run, status=AuditRunStatus.FAILED.value,
                error_message=f"只读仓库不可用: {exc}", finished=True,
            )
            return

        ledger = BudgetLedger.restore(policy, _loads(run.budget_usage, {}))
        scope_dict = _loads(run.scope_json, {})
        scope = AuditScope(
            focus=tuple(scope_dict.get("focus") or ()),
            path_prefixes=tuple(relative_path(p) for p in scope_dict.get("path_prefixes", [])),
            max_tasks=int(scope_dict.get("max_tasks") or policy.max_tasks),
        )
        check = lambda: check_cancel(run_id)
        check()
        if repo is None:
            await db.commit()
            repo = await _repository(scan, scope, ledger, check, automatic=automatic)
        if repo.revision != run.repository_revision:
            raise ToolPolicyError("扫描源码版本已变化，请启动新的 Deep Audit 运行")
        await bb.update_run(db, run, status=AuditRunStatus.PLANNING.value)
        await log_event(
            db, run.scan_id, "run_started",
            {"run_id": run_id, "revision": run.repository_revision,
             "agent": planner.slug if planner else "deterministic_v1",
             "mode": "llm" if use_llm else "deterministic"},
        )

        tasks = await bb.list_tasks(db, run_id)
        if not tasks:
            sast_findings = await _sast_context(db, run.scan_id)
            graph = await assets.read_snapshot(db, run.scan_id, config.get('asset_graph_id')) if config.get('asset_graph_id') else None
            endpoints = assets.endpoint_context(graph) if graph else await _endpoints(repo, ledger, check)
            previous_facts, previous_fingerprints = await _previous_context(
                db, run.scan_id, run_id, repo.revision,
            )
            planner_input = PlannerInput(
                project_info={
                    "scan_id": run.scan_id,
                    "name": scan.name,
                    "source": scan.source.value,
                    "revision": run.repository_revision,
                    "sast_finding_count": len(sast_findings),
                    "endpoint_count": len(endpoints),
                },
                sast_findings=sast_findings,
                endpoints=endpoints,
                existing_facts=previous_facts,
                previous_task_fingerprints=previous_fingerprints,
                scope=scope,
                revision=run.repository_revision,
            )
            async def persist_planner_usage() -> None:
                await bb.update_run(db, run, budget_usage=ledger.snapshot())

            await db.commit()
            if config.get("plan_id"):
                from app.models import AuditPlan
                saved = await db.get(AuditPlan, config["plan_id"])
                if not saved or saved.scan_id != run.scan_id or saved.revision != repo.revision:
                    raise ToolPolicyError("已保存计划失效，请重新预览")
                specs, planning = saved.payload["tasks"], saved.payload["planning"]
            elif config.get("mode") == "skill_audit":
                specs = []
                for index, skill in enumerate(config["skills"]):
                    identity = f"{skill['id']}@{skill['version']}:{skill['sha256']}"
                    specs.append({
                        "task_type": "business_logic", "agent_id": f"skill-{index}",
                        "goal": f"按 {skill['name']} 的完整方法调查项目，并通过只读工具追踪相关入口。"
                                "记录具体文件和行号、攻击条件、已有防护及修复建议。",
                        "priority": 5, "status": "pending",
                        "fingerprint": bb.compute_task_fingerprint("skill", identity, repo.revision, identity),
                        "scope": {"skill": skill, "profile": config["profile"], "binding": config.get("bindings", {}).get(f"skill-{index}"), "skill_tools": skill["manifest"]["tools"],
                                  "path_prefixes": list(scope.path_prefixes), "revision": repo.revision,
                                  "entrypoint_hints": endpoints[:20],
                                  "source_files": list(_relative_files(repo))[:100]},
                    })
                planning = {"source": "uploaded_skill", "model": workers["skill-0"].model_override}
            else:
                specs, planning = await generate_plan(
                    planner_input, _relative_files(repo), ledger, planner, use_llm, check, persist_planner_usage,
                )
            check()
            if not config.get("plan_id") and config.get("mode") != "skill_audit":
                specs = assign_workers(specs, list(workers.values()), run.agent_slug)
            if graph:
                assets.bind_tasks(graph, specs)
            tasks = await bb.upsert_tasks(db, run, specs, config_snapshot={**config, "planner_result": planning})
            await log_event(
                db, run.scan_id, "planner_finished",
                {"run_id": run_id, "task_count": len(specs), **planning,
                 "agent": planner.slug if planner else "deterministic_v1",
                 "model": planner.model_override if planner and use_llm else None},
            )
        await bb.update_run(db, run, status=AuditRunStatus.RUNNING.value)

        concurrency = min(2, max(1, int(config.get("task_concurrency_limit", 1))))
        unfinished = [t for t in tasks if t.status not in (AuditTaskStatus.SKIPPED.value, AuditTaskStatus.COMPLETED.value)]
        remaining = [(t.id, t.agent_id) for t in unfinished if not bb.task_blocked(t)]
        limit_share = bool(config.get("limit_task_share")) and sum(
            task.status != AuditTaskStatus.SKIPPED.value for task in tasks) > 1
        role_failures = len(remaining) < len(unfinished)
        source_changed = False
        first_batch = True
        while remaining and run_id not in _cancel_requested and not ledger.exhausted_dimension:
            ledger.check_time()
            if not first_batch:
                await db.commit()
                current = await _repository(scan, scope, ledger, check, automatic=automatic)
                if current.revision != run.repository_revision:
                    source_changed = True
                    break
            first_batch = False
            batch = []
            selected = set()
            for item in tuple(remaining):
                if config.get("bindings", {}).get(item[1], item[1]) not in selected:
                    batch.append(item)
                    selected.add(config.get("bindings", {}).get(item[1], item[1]))
                    remaining.remove(item)
                if len(batch) == concurrency:
                    break
            digest = await bb.shared_facts_digest(db, run_id)
            cutoff = await db.scalar(select(func.max(AuditFact.id)).where(AuditFact.run_id == run_id)) or 0
            await db.commit()
            if run_id in _cancel_requested:
                break
            stop_batch = asyncio.Event()
            async with asyncio.TaskGroup() as group:
                jobs = [group.create_task(execute_audit_task(
                    run_id, task_id, repo, ledger,
                    workers.get(agent_id) or legacy_agent, use_llm, digest, cutoff, stop_batch, limit_share,
                )) for task_id, agent_id in batch]
            results = [job.result() for job in jobs]
            role_failures |= "failed" in results
            source_changed |= "source_changed" in results
            if source_changed:
                break

        completed = await db.scalar(select(func.count(AuditTask.id)).where(
            AuditTask.run_id == run_id, AuditTask.status == AuditTaskStatus.COMPLETED.value))
        if config.get("stages") and completed and not source_changed and run_id not in _cancel_requested:
            advisory = await audit_advisory.summarize(db, run, config["stages"], ledger, check)
            latest = _loads(run.config_snapshot, {})
            run.config_snapshot = bb._dumps({**latest, "advisory": advisory})
            role_failures |= any(advisory[key]["status"] == "failed" for key in config["stages"])
        exhausted = ledger.exhausted_dimension
        if run_id in _cancel_requested:
            final_status = AuditRunStatus.CANCELLED.value
            message = "用户取消；已保存事实与证据保留"
        elif source_changed:
            final_status = AuditRunStatus.FAILED.value
            message = "扫描源码版本已变化，请启动新的 Deep Audit 运行"
        elif completed and (exhausted or role_failures):
            final_status = AuditRunStatus.PARTIAL.value
            message = "部分任务或复核阶段未完成，已保存结果" + (f"（{exhausted} 预算耗尽）" if exhausted else "")
        elif exhausted or role_failures:
            final_status, message = await _incomplete_result(db, run, exhausted)
        else:
            final_status = AuditRunStatus.COMPLETED.value
            message = None
        await bb.update_run(
            db, run, status=final_status, budget_usage=ledger.snapshot(),
            error_message=message, finished=True,
        )
        await log_event(
            db, run.scan_id, "run_finished",
            {"run_id": run_id, "status": final_status,
             "exhausted_dimension": exhausted, "budget": ledger.snapshot()},
        )


async def _incomplete_result(db, run, exhausted):
    counts = await bb.saved_code_counts(db, run)
    reason = f"预算已耗尽（{exhausted}）" if exhausted else "没有任务正常完成"
    if counts:
        return (AuditRunStatus.PARTIAL.value,
                f"{reason}。{len(counts)} 项任务保存了 {sum(counts.values())} 条代码证据，尚未形成完整结论。")
    return AuditRunStatus.FAILED.value, f"{reason}。没有保存可归属到本次任务的代码证据。"


async def execute_audit_task(
    run_id: int, task_id: int, repo: ReadOnlyRepository, ledger: BudgetLedger,
    worker: RoleConfig | AgentDefinition | None, use_llm: bool, digest: str, cutoff: int,
    stop_batch: asyncio.Event, limit_share: bool = False,
) -> str:
    """Each task owns its session. Writes are short and serialized within this run."""
    def check():
        check_cancel(run_id)
        if stop_batch.is_set():
            raise RepositoryChanged("运行期间源码版本已变化")

    async with async_session() as db:
        run = await db.get(AuditRun, run_id)
        task = await db.get(AuditTask, task_id)
        if run is None or task is None:
            return "failed"
        policy = BudgetPolicy(**worker.policy) if isinstance(worker, RoleConfig) else ledger.policy
        binding = _loads(task.scope_json, {}).get("binding") or task.agent_id
        handle = ledger.handle(f"worker:{binding}", policy)
        status = AuditTaskStatus.FAILED.value
        previous = _loads(task.budget_usage, {})
        if limit_share:
            handle.limit_task({} if previous.get("policy") else previous)
        stop = {}
        outcome = None
        coverage, summary, result = "exception", "", "failed"
        try:
            async with ledger.write_lock:
                check()
                await bb.update_task(db, task, status=AuditTaskStatus.RUNNING.value)
            outcome = await run_worker_task(
                db, run=run, task=task, repo=repo, policy=policy,
                ledger=handle, agent=worker, cancel_check=check, use_llm=use_llm,
                shared_digest=digest, visible_through=cutoff,
            )
            coverage, summary = outcome.coverage, outcome.summary()
            if coverage in {"covered", "partial", "deterministic_verified", "deterministic_uncovered"}:
                status, result = AuditTaskStatus.COMPLETED.value, "completed"
        except DeepAuditCancelled:
            status, coverage, summary, result = AuditTaskStatus.PENDING.value, "cancelled", "已取消，已保存证据可恢复", "cancelled"
        except RepositoryChanged as exc:
            stop_batch.set()
            coverage, summary, result = "source_changed", str(exc), "source_changed"
        except BudgetExceeded as exc:
            scope = "单项" if isinstance(exc, TaskBudgetExceeded) else "角色" if isinstance(exc, RoleBudgetExceeded) else "运行"
            label = {"llm_rounds":"模型轮次", "total_tokens":"Token", "seconds":"时间", "tool_calls":"工具调用"}.get(exc.dimension, exc.dimension)
            coverage = "budget_exhausted"
            summary = f"{scope}{label}预算不足（上限 {exc.limit:g}）"
            stop = {"scope": scope, "dimension": exc.dimension, "limit": exc.limit}
            if exc.required:
                stop.update(required=exc.required, remaining=max(0, exc.limit - exc.used))
                summary += f"，剩余 {stop['remaining']}，下次调用预计至少需要 {exc.required} Token"
        except Exception as exc:
            logger.warning("Deep Audit task failed run=%s task=%s: %s", run_id, task_id, type(exc).__name__)
            coverage, summary = "exception", f"任务异常：{type(exc).__name__}"
            await db.rollback()
            run = await db.get(AuditRun, run_id)
            task = await db.get(AuditTask, task_id)

        async with ledger.write_lock:
            if run_id in _cancel_requested:
                status, coverage, summary, result = AuditTaskStatus.PENDING.value, "cancelled", "已取消，已保存证据可恢复", "cancelled"
            usage = dict(handle.usage)
            if not limit_share and not previous.get("policy"):
                usage = {key: (previous.get(key) or 0) + value for key, value in usage.items()}
            if outcome and outcome.progress_log:
                usage["progress_log"] = outcome.progress_log
            if status == AuditTaskStatus.FAILED.value and not stop:
                reason = (outcome.stop_reason or " ".join(outcome.notes)) if outcome else summary
                usage["worker_stop_reason"] = reason or "任务结束时未形成有效结论"
            if stop and coverage == "budget_exhausted":
                usage["stop"] = stop
            await bb.update_task(db, task, status=status, result_summary=summary,
                                 budget_usage={**usage, "coverage": coverage})
            await bb.update_run(db, run, budget_usage=ledger.snapshot())
        return result


def resume_blocker(run, tasks) -> str | None:
    """Read-only check shared by the UI and the resume endpoint, including old runs."""
    usage = _loads(run.budget_usage, {})
    policy = usage.get("policy") or _loads(run.config_snapshot, {}).get("policy") or {}
    remaining = [t for t in tasks if t.status not in ("completed", "skipped")]
    blocked = remaining and all(bb.task_blocked(t) for t in remaining)
    reserved = sum((usage.get("reserved_tokens") or {}).values())
    tokens = (usage.get("total_tokens") or 0) + reserved
    limit = policy.get("max_total_tokens")
    for key, used, name in (("total_tokens", tokens, "Token"), ("llm_rounds", usage.get("llm_rounds"), "模型轮次"),
                            ("seconds", usage.get("elapsed_seconds"), "时间"), ("tool_calls", usage.get("tool_calls"), "工具调用")):
        maximum = policy.get("max_" + key)
        if usage.get("exhausted_dimension") == key or (maximum and (used or 0) >= maximum):
            return f"{name}预算不足，恢复不会重置额度。已有记录已保留。"
    if blocked and any(_loads(t.budget_usage, {}).get("coverage") != "budget_exhausted" for t in remaining):
        return "剩余任务已触发执行限制，恢复不会重置限制。已有结果已保留。"
    if blocked or usage.get("exhausted_dimension"):
        detail = f"本次运行剩余 {max(0,limit-tokens):,} Token。" if limit else ""
        return f"预算受限，恢复不会重置额度。{detail}请查看任务明细。"
    if tasks and not remaining:
        return "没有可恢复的调查任务。"
    return None


async def resume_run(run_id: int, *, use_llm: bool | None = None) -> AuditRun | None:
    """Re-open an interrupted/cancelled run and continue with the same blackboard."""
    async with _dispatch_lock:
        if is_active(run_id):
            raise ValueError("运行仍在执行中，不能恢复")
        async with async_session() as db:
            current = await bb.get_run(db, run_id)
            if current is None:
                return None
            active_ids = [active_id for active_id in _active_runs if is_active(active_id)]
            if active_ids and await db.scalar(
                select(AuditRun.id).where(AuditRun.id.in_(active_ids), AuditRun.scan_id == current.scan_id).limit(1)
            ):
                raise ValueError("该扫描已有 Deep Audit 运行正在执行中")
            if current.status == AuditRunStatus.COMPLETED.value:
                return None
            scan = await db.get(ScanTask, current.scan_id)
            if not scan or scan.status in (ScanStatus.SCANNING, ScanStatus.CLONING, ScanStatus.LLM_AUDITING, ScanStatus.ANALYZING):
                raise ValueError(workflow.CONFLICT)
            reason = resume_blocker(current, await bb.list_tasks(db, run_id))
            if reason:
                raise ValueError(reason)
            owner = await workflow.claim(db, current.scan_id, _loads(current.config_snapshot, {}).get("mode", "deep_audit_v1"), run_id)
            run = await bb.resume_run(db, run_id)
            if run is None:
                return None
            effective_llm = use_llm if use_llm is not None else bool(
                _loads(run.config_snapshot, {}).get("llm_configured")
            )
        task = asyncio.create_task(
            workflow.supervise(async_session, owner, execute_run(run_id, use_llm=effective_llm), lambda: request_cancel(run_id)), name=f"deep-audit-run-{run_id}"
        )
        _active_runs[run_id] = task

        def _clear(done: asyncio.Task) -> None:
            if _active_runs.get(run_id) is done:
                _active_runs.pop(run_id, None)
                clear_cancel(run_id)

        task.add_done_callback(_clear)
    return run


async def plan_preview(
    db: AsyncSession, scan_id: int, scope: AuditScope, *,
    planner_slug: str | None = None, worker_slugs: list[str] | None = None,
    agent_slug: str | None = None, options=None,
) -> dict:
    """Persist a preview without starting workers."""
    scan = await db.get(ScanTask, scan_id)
    if scan is None:
        raise ValueError(f"扫描不存在: {scan_id}")
    planner_row, worker_rows = await resolve_lineup(db, planner_slug, worker_slugs, agent_slug)
    policy = await BudgetPolicy.for_new_run(db)
    policy = configured_policy(policy, options)
    if agent_slug:
        policy = policy.constrained_by(worker_rows[0])
    planner = freeze_role(planner_row, policy) if planner_row else None
    workers = [freeze_role(row, policy) for row in worker_rows] or [builtin_worker(policy)]
    sast_findings = await _sast_context(db, scan_id)
    preview_scope = scope.normalised(policy.max_tasks)
    ledger = BudgetLedger(policy)
    try:
        repo = await _repository(scan, preview_scope, ledger)
        endpoints = await _endpoints(repo, ledger)
    except (TimeoutError, BudgetExceeded) as exc:
        raise ToolPolicyError("生成审计计划超时") from exc
    previous_facts, previous_fps = await _previous_context(db, scan_id, -1, repo.revision)
    data = PlannerInput(
        project_info={"scan_id": scan_id, "name": scan.name},
        sast_findings=sast_findings,
        endpoints=endpoints,
        existing_facts=previous_facts,
        previous_task_fingerprints=previous_fps,
        scope=preview_scope,
        revision=repo.revision,
    )
    specs, planning = await generate_plan(
        data, _relative_files(repo), ledger, planner, is_llm_configured(), ledger.check_time,
    )
    assigned = assign_workers(specs, workers, workers[0].slug)
    stages = await audit_advisory.resolve_stages(db, options, policy, is_llm_configured())
    digest = workflow.signature(preview_scope, planner, workers, policy, is_llm_configured(), stages)
    plan_id = await workflow.save_plan(db, scan_id, repo.revision, digest, assigned, planning, ledger.snapshot())
    return {
        "plan_id": plan_id,
        "scan_id": scan_id,
        "revision": repo.revision,
        "scope": preview_scope.to_dict(),
        "tasks": assigned,
        "planner_result": planning,
    }
