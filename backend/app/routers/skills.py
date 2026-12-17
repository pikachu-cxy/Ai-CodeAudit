"""Authenticated Skill package management and audit run projections."""
import asyncio
import base64
import io
import json
import zipfile
from typing import Literal

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile
from fastapi.responses import Response
from pydantic import BaseModel, Field
from collections import defaultdict
from sqlalchemy.orm import defer
from app.models import AuditTask, Finding
from app.services import audit_workflow as workflow, audit_advisory
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.dependencies.auth import require_admin, require_auth
from app.models import AuditEvidence, AuditFact, AuditRun, AuditSkillDefinition, Project, ScanTask, dt_iso
from app.services import audit_skill_service as service, blackboard_service as bb, deep_audit_service as deep
from app.services.auth_service import get_system_setting, set_system_setting
from app.services.deep_audit_budget import BudgetPolicy, get_fee_settings
from app.services.llm_provider import is_llm_configured, resolve_model

router = APIRouter(prefix="/api", tags=["skills"], dependencies=[Depends(require_auth)])


class SkillRef(BaseModel):
    id: str = Field(min_length=1, max_length=64)
    version: str = Field(min_length=1, max_length=32)


class SkillBudget(BaseModel):
    max_iterations: int = Field(default=30, ge=3, le=80)
    timeout_seconds: int = Field(default=900, ge=30, le=3600)


class SkillOptions(BaseModel):
    reviewer_slug: str | None = Field(default=None, min_length=2, max_length=64)
    reporter_slug: str | None = Field(default=None, min_length=2, max_length=64)
    worker_slugs: list[str] | None = Field(default=None, min_length=1, max_length=3)
    skills: list[SkillRef] = Field(default_factory=list, max_length=6)
    profile: Literal["stable", "balanced", "broad"] = "balanced"
    budget: SkillBudget = Field(default_factory=SkillBudget)


class DefaultsIn(BaseModel):
    skills: list[SkillRef] | None = Field(default=None, max_length=6)


class EnabledIn(BaseModel):
    enabled: bool


async def _uploaded(file: UploadFile, errors=None) -> list[dict]:
    content = await file.read(service.MAX_BYTES + 1)
    try:
        return await asyncio.to_thread(service.parse_bundle, content, file.filename or "", errors)
    except (ValueError, UnicodeError) as exc:
        raise HTTPException(400, str(exc)) from exc


async def _require_skill(db, skill_id, version):
    row = await service.find_skill(db, skill_id, version)
    if row is None:
        raise HTTPException(404, "Skill 不存在")
    return row


@router.get("/skills")
async def list_skills(db: AsyncSession = Depends(get_db)):
    rows = (await db.scalars(select(AuditSkillDefinition).options(
        defer(AuditSkillDefinition.files), defer(AuditSkillDefinition.instructions)).order_by(AuditSkillDefinition.id.desc()))).all()
    return [service.skill_out(row) for row in rows]


@router.post("/skills/validate-bundle")
async def validate_bundle(file: UploadFile = File(...)):
    errors = []
    packages = await _uploaded(file, errors)
    return {"errors": errors, "skills": [
        {**{k: v for k, v in package.items() if k not in {"files", "references"}},
         "reference_sizes": {path: len(text) for path, text in package["references"].items()}}
        for package in packages
    ]}


@router.post("/skills/validate")
async def validate_skill(file: UploadFile = File(...)):
    packages = await _uploaded(file)
    if len(packages) != 1:
        raise HTTPException(400, "包含多个 Skill，请使用批量校验")
    return {k: v for k, v in packages[0].items() if k != "files"}


@router.post("/skills/install-bundle")
async def install_bundle(file: UploadFile = File(...), paths: str = Form("[]"), db: AsyncSession = Depends(get_db)):
    packages = await _uploaded(file, [])
    try:
        selected = json.loads(paths)
        if not isinstance(selected, list) or not selected or any(not isinstance(p, str) for p in selected):
            raise ValueError("请选择要安装的 Skill 目录")
        if len(selected) != len(set(selected)) or set(selected) - {p["path"] for p in packages}:
            raise ValueError("所选 Skill 目录无效")
        rows = await service.install_bundle(db, [p for p in packages if p["path"] in selected])
    except (ValueError, TypeError) as exc:
        await db.rollback()
        raise HTTPException(409 if "版本" in str(exc) else 400, str(exc)) from exc
    return {"skills": [service.skill_out(row) for row in rows]}


@router.post("/skills/install")
async def install_skill(file: UploadFile = File(...), db: AsyncSession = Depends(get_db)):
    packages = await _uploaded(file)
    if len(packages) != 1:
        raise HTTPException(400, "包含多个 Skill，请使用批量安装")
    try:
        rows = await service.install_bundle(db, packages)
    except ValueError as exc:
        await db.rollback()
        raise HTTPException(409, str(exc)) from exc
    return service.skill_out(rows[0])


async def _defaults(db, project_id=None):
    if project_id is not None:
        if await db.get(Project, project_id) is None:
            raise HTTPException(404, "项目不存在")
        saved = await get_system_setting(db, f"skill_defaults:project:{project_id}")
        if saved is not None:
            return {"source": "project", "skills": json.loads(saved)}
    saved = await get_system_setting(db, "skill_defaults:system")
    return {"source": "system", "skills": json.loads(saved) if saved else []}


@router.get("/skills/defaults")
async def system_defaults(db: AsyncSession = Depends(get_db)):
    return await _defaults(db)


@router.put("/skills/defaults", dependencies=[Depends(require_admin)])
async def save_system_defaults(body: DefaultsIn, db: AsyncSession = Depends(get_db)):
    refs = [ref.model_dump() for ref in body.skills or []]
    try:
        if refs:
            await service.resolve_skills(db, refs)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    await set_system_setting(db, "skill_defaults:system", json.dumps(refs))
    await db.commit()
    return await _defaults(db)


@router.get("/projects/{project_id}/skill-defaults")
async def project_defaults(project_id: int, db: AsyncSession = Depends(get_db)):
    return await _defaults(db, project_id)


@router.put("/projects/{project_id}/skill-defaults")
async def save_project_defaults(project_id: int, body: DefaultsIn, db: AsyncSession = Depends(get_db)):
    from app.models import SystemSetting

    await _defaults(db, project_id)
    refs = [ref.model_dump() for ref in body.skills] if body.skills is not None else None
    try:
        if refs:
            await service.resolve_skills(db, refs)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    key = f"skill_defaults:project:{project_id}"
    if refs is None:
        row = await db.get(SystemSetting, key)
        if row:
            await db.delete(row)
        await db.commit()
    else:
        await set_system_setting(db, key, json.dumps(refs))
        await db.commit()
    return await _defaults(db, project_id)


async def prepare_audit(db, scan_id, options: SkillOptions):
    if await db.get(ScanTask, scan_id) is None:
        raise ValueError("扫描不存在")
    if not is_llm_configured():
        raise ValueError("请先在 LLM 设置中配置 API Key")
    skills = await service.resolve_skills(db, [ref.model_dump() for ref in options.skills])
    policy = await BudgetPolicy.for_new_run(db)
    if len(options.worker_slugs or []) > len(skills):
        raise ValueError("Worker 数量不能超过选中的方法数")
    if len(skills) > policy.max_tasks:
        raise ValueError("所选 Skill 数量超过当前任务预算")
    return skills, {
        "max_iterations": min(options.budget.max_iterations, policy.max_llm_rounds),
        "timeout_seconds": min(options.budget.timeout_seconds, policy.max_seconds),
    }


@router.post("/scans/{scan_id}/llm-audit/plan")
async def skill_plan(scan_id: int, body: SkillOptions, db: AsyncSession = Depends(get_db)):
    try:
        _, budget = await prepare_audit(db, scan_id, body)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    try:
        _, workers = await deep.resolve_lineup(db, None, body.worker_slugs, None)
        policy = await BudgetPolicy.for_new_run(db)
        await audit_advisory.resolve_stages(db, body, policy, True)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    models = [deep.freeze_role(row, policy).model_override for row in workers]
    return {"model": " / ".join(models) or resolve_model("agent"), "profile": body.profile,
            "max_total_tokens": policy.max_total_tokens, "budget": budget}


async def start_skill_audit(db, scan_id, options: SkillOptions):
    skills, budget = await prepare_audit(db, scan_id, options)
    run = await deep.start_deep_audit(db, deep.DeepAuditStartOptions(
        scan_id=scan_id, worker_slugs=options.worker_slugs, reviewer_slug=options.reviewer_slug,
        reporter_slug=options.reporter_slug, audit_skills=skills, skill_profile=options.profile, skill_budget=budget))
    return {"status": "started", "mode": "skill_audit", "run_id": run.id}


@router.get("/scans/{scan_id}/audit-runs")
async def audit_runs(scan_id: int, db: AsyncSession = Depends(get_db)):
    if await db.get(ScanTask, scan_id) is None:
        raise HTTPException(404, "扫描不存在")
    runs = (await db.scalars(select(AuditRun).where(AuditRun.scan_id == scan_id,
        AuditRun.agent_slug == "skill-audit").order_by(AuditRun.id.desc()).limit(50))).all()
    runs = [r for r in runs if bb._loads(r.config_snapshot, {}).get("mode") == "skill_audit"]
    if not runs:
        return []
    ids = [r.id for r in runs]
    live = await workflow.live_ids(db, scan_id)
    tasks_by_run = defaultdict(list)
    for task in await db.scalars(select(AuditTask).where(AuditTask.run_id.in_(ids)).order_by(AuditTask.id)):
        tasks_by_run[task.run_id].append(task)
    linked = defaultdict(dict)
    rows = await db.execute(select(AuditFact.task_id, AuditFact.run_id, AuditFact.id, AuditFact.summary,
        Finding.id, Finding.metadata_json, Finding.review_status).join(Finding, Finding.id == AuditFact.finding_id)
        .where(AuditFact.run_id.in_(ids)))
    for task_id, run_id, fact_id, summary, finding_id, metadata, review in rows:
        origin = bb._loads(metadata, {})
        linked[task_id][finding_id] = {"finding_id": finding_id, "summary": summary,
            "added": origin.get("deep_audit_run_id") == run_id and origin.get("audit_fact_id") == fact_id,
            "review_status": review.value}
    paths = defaultdict(set)
    rows = await db.execute(select(AuditFact.task_id, AuditEvidence.file_path).join(
        AuditEvidence, AuditEvidence.fact_id == AuditFact.id).where(AuditFact.run_id.in_(ids)).distinct())
    for task_id, path in rows:
        paths[task_id].add(path)
    output = []
    for run in runs:
        config = bb._loads(run.config_snapshot, {})
        tasks = tasks_by_run[run.id]
        results = []
        for task in tasks:
            usage = bb._loads(task.budget_usage, {})
            candidates = list(linked[task.id].values())
            results.append({"id": str(task.id), "status": task.status,
                "rounds": usage.get("llm_rounds", 0), "tools": usage.get("tool_calls", 0),
                "findings": len(candidates), "added": sum(c["added"] for c in candidates), "candidates": candidates,
                "summary": task.result_summary, "coverage": usage.get("coverage", "uncovered"),
                "files_read": sorted(paths[task.id])})
        status = run.status
        if status in ("pending", "planning", "running"):
            status = "running" if run.id in live or deep.is_active(run.id) else "interrupted"
        output.append({"id": run.id, "status": status, "profile": config.get("profile", "balanced"),
            "model": " / ".join(dict.fromkeys(w["model_override"] for w in config.get("lineup", {}).get("workers", []))),
            "skills": config.get("skills", []), "results": results,
            "advisory": config.get("advisory"), "usage": bb._loads(run.budget_usage, {}),
            "created_at": dt_iso(run.created_at), "error_message": run.error_message})
    return output


@router.get("/skills/{skill_id}/{version}/package")
async def download_skill(skill_id: str, version: str, db: AsyncSession = Depends(get_db)):
    row = await _require_skill(db, skill_id, version)
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for path, content in (await service.read_archive(db, row)).items():
            archive.writestr(path, base64.b64decode(content))
    return Response(buffer.getvalue(), media_type="application/zip", headers={
        "Content-Disposition": f'attachment; filename="{row.skill_id}-{row.version}.zip"'})


@router.get("/skills/{skill_id}/{version}")
async def skill_detail(skill_id: str, version: str, db: AsyncSession = Depends(get_db)):
    row = await _require_skill(db, skill_id, version)
    return service.skill_out(row, detail=True, archive=await service.read_archive(db, row, documents_only=True))


@router.patch("/skills/{skill_id}/{version}")
async def enable_skill(skill_id: str, version: str, body: EnabledIn, db: AsyncSession = Depends(get_db)):
    row = await _require_skill(db, skill_id, version)
    if not body.enabled:
        from app.models import SystemSetting
        defaults = await db.scalars(select(SystemSetting).where(
            SystemSetting.setting_key.startswith("skill_defaults:", autoescape=True)))
        for entry in defaults:
            refs = json.loads(entry.setting_value)
            kept = [r for r in refs if (r["id"], r["version"]) != (skill_id, version)]
            if len(kept) != len(refs):
                entry.setting_value = json.dumps(kept)
    row.enabled = body.enabled
    await db.commit()
    return service.skill_out(row)


from app.services import audit_configuration as config


@router.get("/ai-audit/settings")
async def read_settings(user: dict = Depends(require_auth), scan_id: int | None = None, project_id: int | None = None, db: AsyncSession = Depends(get_db)):
    scan = await db.get(ScanTask, scan_id) if scan_id is not None else None
    if scan_id is not None and not scan:
        raise HTTPException(404, "扫描不存在")
    if scan:
        project_id = scan.project_id
    if project_id is not None and not await db.get(Project, project_id):
        raise HTTPException(404, "项目不存在")
    resolved = await config.resolve(db, project_id, scan)
    inherited = await config.resolve(db, project_id)
    system = await config.resolve(db)
    return {**resolved, "system": system["effective"], "can_edit_project": user.get("role") == "admin",
            "inherited": inherited["effective"], "inherited_sources": inherited["sources"],
            "teams": await config.teams(db), "configured": is_llm_configured()}


@router.post("/ai-audit/check")
async def check_options(body: config.Options, project_id: int | None = None, db: AsyncSession = Depends(get_db)):
    """Check a draft without creating a run or contacting the model."""
    if project_id is not None and not await db.get(Project, project_id):
        raise HTTPException(404, "项目不存在")
    try:
        resolved = await config.resolve(db, project_id, override=config.parse_options(body.model_dump()))
        summary, _, _ = await config.prepare(db, resolved["effective"])
        fees = await get_fee_settings(db)
        return {**summary, "sources": resolved["sources"], "configured": is_llm_configured(), "fee_mode": fees.mode if fees else "unlimited"}
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc


@router.post("/ai-audit/teams", dependencies=[Depends(require_admin)])
async def create_team(body: config.Team, db: AsyncSession = Depends(get_db)):
    try:
        return await config.save_team(db, body.model_dump())
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc


@router.put("/ai-audit/defaults", dependencies=[Depends(require_admin)])
async def set_defaults(body: config.Options, project_id: int | None = None, db: AsyncSession = Depends(get_db)):
    if project_id is not None and not await db.get(Project, project_id):
        raise HTTPException(404, "项目不存在")
    try:
        await config.save_defaults(db, project_id, body)
        return await config.resolve(db, project_id)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc


@router.put("/scans/{scan_id}/ai-audit/settings")
async def save_scan_settings(scan_id: int, body: config.Options, db: AsyncSession = Depends(get_db)):
    scan = await db.get(ScanTask, scan_id)
    if not scan:
        raise HTTPException(404, "扫描不存在")
    try:
        await config.store_scan_options(db, scan, body.model_dump())
        await db.commit()
        return await config.resolve(db, scan.project_id, scan)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc


@router.post("/scans/{scan_id}/ai-audit/preview")
async def preview_scan_settings(scan_id: int, body: config.Options, db: AsyncSession = Depends(get_db)):
    scan = await db.get(ScanTask, scan_id)
    if not scan:
        raise HTTPException(404, "扫描不存在")
    try:
        return await config.dispatch(db, scan, override=body, preview=True)
    except (ValueError, OSError, deep.ToolPolicyError, deep.BudgetExceeded) as exc:
        raise HTTPException(400, str(exc)) from exc
