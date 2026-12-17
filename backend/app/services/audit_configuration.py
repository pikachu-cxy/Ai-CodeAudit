"""One configuration resolver for new scans, manual runs and scheduled audits."""
from __future__ import annotations

import hashlib
import json
import uuid
from typing import Literal
from types import SimpleNamespace

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from app.config import settings
from app.models import ScanAuditOptions, ScanKind, SystemSetting
from app.services import audit_advisory, audit_skill_service as methods, deep_audit_service as engine
from app.services.auth_service import get_system_setting, set_system_setting
from app.services.deep_audit_budget import BudgetPolicy, DEFAULT_AUDIT_ROUNDS, system_defaults
from app.services.deep_audit_lineup import resolve_lineup
from app.services.deep_audit_planner import AuditScope
from app.services.llm_provider import is_llm_configured


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Method(Strict):
    id: str = Field(min_length=1, max_length=64)
    version: str = Field(min_length=1, max_length=32)


class Team(Strict):
    name: str = Field(min_length=1, max_length=48)
    planner: str = Field(default="", max_length=64)
    workers: list[str] = Field(default_factory=list, max_length=3)
    reviewer: str = Field(default="", max_length=64)
    reporter: str = Field(default="", max_length=64)
    focus: list[Literal["authz", "injection", "business_logic"]] = Field(default_factory=list, max_length=3)


class Options(Strict):
    # null inherits, [] chooses the built-in method, "" the built-in team.
    auto: bool | None = None
    skills: list[Method] | None = Field(default=None, max_length=6)
    team_id: str | None = Field(default=None, max_length=32)
    profile: Literal["stable", "balanced", "broad"] | None = None
    rounds: int | None = Field(default=None, ge=3, le=80)
    seconds: int | None = Field(default=None, ge=30, le=3600)
    max_tasks: int | None = Field(default=None, ge=1, le=50)
    paths: list[str] | None = Field(default=None, max_length=20)


def parse_options(value):
    try:
        options = Options.model_validate_json(value) if isinstance(value, str) else Options.model_validate(value)
        if options.paths:
            options.paths = [path.strip() for path in options.paths if path.strip()]
        return options
    except ValidationError as exc:
        raise ValueError("AI 审计配置格式错误，请检查方法版本、阵容和预算") from exc


async def teams(db):
    return json.loads(await get_system_setting(db, "audit:teams:v1", "[]"))


async def save_team(db, body):
    team = Team.model_validate(body)
    await resolve_lineup(db, team.planner or None, team.workers or None, None)
    if not team.name.strip():
        raise ValueError("请填写阵容名称")
    existing = await teams(db)
    if len(existing) >= 80:
        raise ValueError("阵容版本已达上限")
    from app.models import AgentDefinition
    from sqlalchemy import select
    for role in ("reviewer", "reporter"):
        slug = getattr(team, role)
        if slug and not await db.scalar(select(AgentDefinition.id).where(
                AgentDefinition.slug == slug, AgentDefinition.enabled.is_(True), AgentDefinition.role == role)):
            raise ValueError("复核或报告角色不可用")
    row = {**team.model_dump(), "id": uuid.uuid4().hex,
           "version": 1 + max((t["version"] for t in existing if t["name"] == team.name), default=0)}
    record = json.dumps([row, *existing], ensure_ascii=False)
    if len(record.encode()) > 60000:
        raise ValueError("阵容配置过大")
    await set_system_setting(db, "audit:teams:v1", record)
    await db.commit()
    return row


async def save_defaults(db, project_id, options):
    scope = f"project:{project_id}" if project_id else "system"
    options = parse_options(options.model_dump())
    parent = await resolve(db) if project_id else {"effective": base_options()}
    await prepare(db, {**parent["effective"], **options.model_dump(exclude_none=True)})
    values = options.model_dump(exclude_none=True)
    skills = values.pop("skills", None)
    if skills is not None:
        await set_system_setting(db, f"skill_defaults:{scope}", json.dumps(skills))
    else:
        old = await db.get(SystemSetting, f"skill_defaults:{scope}")
        if old:
            await db.delete(old)
    await set_system_setting(db, "audit:defaults:" + scope, json.dumps(values))
    await db.commit()


async def options_for(db, scan):
    saved = await db.get(ScanAuditOptions, scan.id)
    return parse_options(saved.options if saved else {})


async def store_scan_options(db, scan, value):
    options = parse_options(value)
    resolved = await resolve(db, scan.project_id, override=options)
    await prepare(db, resolved["effective"])
    await db.flush()
    row = await db.get(ScanAuditOptions, scan.id)
    if not row:
        row = ScanAuditOptions(scan_id=scan.id)
        db.add(row)
    row.options = options.model_dump(exclude_none=True)
    await db.flush()


def base_options():
    return dict(auto=settings.llm_code_audit_enabled, team_id="", skills=[], profile=settings.llm_audit_profile or "balanced",
                rounds=DEFAULT_AUDIT_ROUNDS, seconds=900, max_tasks=6, paths=[])


async def resolve(db, project_id=None, scan=None, override=None):
    base = base_options()
    sources = dict.fromkeys(base, "system")
    layers = {}
    for key in ["system"] + ([f"project:{project_id}"] if project_id else []):
        raw = (await system_defaults(db) if key == "system" else
               json.loads(await get_system_setting(db, "audit:defaults:" + key, "{}")))
        refs = await get_system_setting(db, "skill_defaults:" + key)
        if refs is not None:
            raw["skills"] = json.loads(refs)
        layers[key.split(":")[0]] = parse_options(raw).model_dump(exclude_none=True)
    if override is not None or scan is not None:
        saved = override if override is not None else await options_for(db, scan)
        layers["scan"] = saved.model_dump(exclude_none=True)
    for level, values in layers.items():
        base.update(values)
        sources.update(dict.fromkeys(values, level))
    return {"effective": base, "sources": sources, "layers": layers}


async def prepare(db, cfg, custom_team=None, focus=None):
    """Resolve the same constraints for editing, saving, preview and execution."""
    team = custom_team or next((t for t in await teams(db) if t["id"] == cfg["team_id"]), None)
    if not team and cfg["team_id"]:
        raise ValueError("阵容版本已失效，请重新选择")
    team = team or {"name": "内置阵容", "workers": [], "focus": []}
    workers = team.get("workers") or None
    skills = await methods.resolve_skills(db, cfg["skills"]) if cfg["skills"] else []
    if skills and len(workers or []) > len(skills):
        raise ValueError(f"团队有 {len(workers)} 个执行角色，当前只选了 {len(skills)} 个 Skill。请增加方法或选择较小的团队。")
    policy = await BudgetPolicy.for_new_run(db)
    budget = {"max_iterations": min(cfg["rounds"], policy.max_llm_rounds),
              "timeout_seconds": min(cfg["seconds"], policy.max_seconds)}
    task_limit = min(policy.max_tasks, cfg["max_tasks"])
    if len(skills) > task_limit:
        raise ValueError(f"已选 {len(skills)} 个 Skill，本次最多 {task_limit} 个任务。请减少方法或调整预算。")
    from app.services.deep_audit_guards import relative_path
    paths = list(dict.fromkeys(relative_path(p) for p in cfg["paths"]))
    planner = None if skills else team.get("planner") or None
    directions = focus or team.get("focus") or []
    planner_row, roles = await resolve_lineup(db, planner, workers, None)
    stages = await audit_advisory.resolve_stages(db, SimpleNamespace(
        reviewer_slug=team.get("reviewer"), reporter_slug=team.get("reporter")), policy, True)
    limits = {"rounds": budget["max_iterations"], "seconds": budget["timeout_seconds"],
              "max_tasks": task_limit, "tokens": policy.max_total_tokens}

    def role_info(slug, role_policy):
        return {"name": slug, "rounds": min(limits["rounds"], role_policy["max_llm_rounds"]),
                "tokens": role_policy["max_total_tokens"]}

    participants = [role_info(row.slug, policy.constrained_by(row).to_dict())
                    for row in ([planner_row] if planner_row else []) + roles]
    participants += [role_info(spec["slug"], spec["policy"]) for spec in stages.values()]
    effective = {**cfg, "paths": paths, "max_tasks": limits["max_tasks"],
                 "rounds": limits["rounds"], "seconds": limits["seconds"]}
    summary = {"round_budget": {"requested": cfg["rounds"], "ceiling": policy.max_llm_rounds},
               "limits": limits, "roles": participants, "team": team, "settings": effective,
               "planning": "skill" if skills else "agent" if planner else "builtin"}
    signature = json.dumps([summary, directions, [s["sha256"] for s in skills]], sort_keys=True)
    summary["revision"] = hashlib.sha256(signature.encode()).hexdigest()
    return summary, skills, budget


async def dispatch(db, scan, *, override=None, trigger="manual", preview=False, plan_id=None,
                   custom_team=None, focus=None, expected_config=None):
    if scan.scan_kind == ScanKind.RETEST:
        raise ValueError("复测任务仅支持核实上次结果")
    if not is_llm_configured():
        raise ValueError("请先配置 AI 模型")
    if override is not None:
        override = parse_options(override.model_dump())
    resolved = await resolve(db, scan.project_id, scan, override)
    cfg = resolved["effective"]
    summary, skills, budget = await prepare(db, cfg, custom_team, focus)
    if expected_config and summary["revision"] != expected_config:
        raise ValueError("默认设置、团队或预算已变化，请刷新配置并重新预览")
    if skills and plan_id:
        raise ValueError("方法已切换，请重新预览")
    team = summary["team"]
    workers = team.get("workers") or None
    planner = None if skills else team.get("planner") or None
    directions = focus or team.get("focus") or []
    paths = summary["settings"]["paths"]
    meta = {**summary, "trigger": trigger, "sources": resolved["sources"]}
    options = engine.DeepAuditStartOptions(scan_id=scan.id, planner_slug=planner, worker_slugs=workers,
        reviewer_slug=team.get("reviewer") or None, reporter_slug=team.get("reporter") or None,
        audit_skills=skills, skill_profile=cfg["profile"], skill_budget=budget, plan_id=plan_id,
        focus=directions, path_prefixes=paths, max_tasks=summary["limits"]["max_tasks"], audit_config=meta)
    if preview:
        if skills:
            tasks = [{"goal": s["name"] + " @ " + s["version"],
                      "agent_id": workers[i % len(workers)] if workers else f"skill-{i}"}
                     for i, s in enumerate(skills)]
            plan = {"tasks": tasks}
        else:
            plan = await engine.plan_preview(db, scan.id, AuditScope(tuple(directions), tuple(paths), options.max_tasks),
                planner_slug=planner, worker_slugs=workers, options=options)
        return {**plan, "config": meta, "budget": budget, "tokens": summary["limits"]["tokens"]}
    run = await engine.start_deep_audit(db, options)
    return {"status": "started", "mode": "skill_audit" if skills else "deep_audit_v1", "run_id": run.id}
