"""Persistent preview plans and cross-process ownership of audit jobs."""
import asyncio
import hashlib
import json
import time
import uuid
from contextlib import suppress
from dataclasses import asdict

from sqlalchemy import delete, select, update
from sqlalchemy.exc import IntegrityError

from app.models import AuditPlan, AuditLease

TTL = 120
CONFLICT = "该扫描已有任务正在执行中，请等待完成或先取消"


def signature(scope, planner, workers, policy, configured, extras):
    data = [scope.to_dict(), asdict(planner) if planner else None,
            [asdict(w) for w in workers], policy.to_dict(), configured, extras]
    return hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()


async def save_plan(db, scan_id, revision, digest, tasks, planning, usage):
    now = int(time.time())
    await db.execute(delete(AuditPlan).where(AuditPlan.expires_at <= now))
    key = uuid.uuid4().hex
    db.add(AuditPlan(id=key, scan_id=scan_id, revision=revision, digest=digest,
                     payload={"tasks": tasks, "planning": planning, "usage": usage},
                     expires_at=now + 3600))
    await db.commit()
    return key


async def read_plan(db, key, scan_id, revision, digest):
    row = await db.get(AuditPlan, key)
    if not row or row.scan_id != scan_id or row.revision != revision or row.digest != digest or row.expires_at <= time.time():
        raise ValueError("预览已过期或源码、范围、角色、预算已变化，请重新预览")
    return row.payload


async def claim(db, scan_id, kind, run_id=None, *, from_pipeline=False):
    from app.services.scan_runtime import is_scan_pipeline_active, owns_pipeline
    if is_scan_pipeline_active(scan_id) and not (from_pipeline and owns_pipeline(scan_id)):
        raise ValueError(CONFLICT)
    now = int(time.time())
    owner = uuid.uuid4().hex
    await db.execute(delete(AuditLease).where(AuditLease.scan_id == scan_id, AuditLease.expires_at <= now))
    db.add(AuditLease(scan_id=scan_id, owner=owner, kind=kind, run_id=run_id,
                      expires_at=now + TTL, cancelled=False))
    try:
        await db.flush()
    except IntegrityError as exc:
        await db.rollback()
        raise ValueError(CONFLICT) from exc
    return owner


async def release(factory, owner):
    async with factory() as db:
        await db.execute(delete(AuditLease).where(AuditLease.owner == owner))
        await db.commit()


async def supervise(factory, owner, job, cancel):
    async def heartbeat():
        while True:
            await asyncio.sleep(10)
            try:
                async with factory() as db:
                    result = await db.execute(update(AuditLease).where(
                        AuditLease.owner == owner,
                        AuditLease.expires_at > time.time()).values(expires_at=int(time.time()) + TTL))
                    requested = await db.scalar(select(AuditLease.cancelled).where(AuditLease.owner == owner))
                    await db.commit()
                    if requested:
                        cancel()
                    if not result.rowcount:
                        cancel()
                        return
            except Exception:
                cancel()
                raise

    pulse = asyncio.create_task(heartbeat())
    try:
        return await job
    finally:
        pulse.cancel()
        try:
            with suppress(asyncio.CancelledError):
                await pulse
        finally:
            await release(factory, owner)


async def live_ids(db, scan_id):
    return set((await db.scalars(select(AuditLease.run_id).where(
        AuditLease.scan_id == scan_id, AuditLease.expires_at > time.time(),
        AuditLease.run_id.is_not(None)))).all())


async def signal(db, run_id):
    result = await db.execute(update(AuditLease).where(
        AuditLease.run_id == run_id, AuditLease.expires_at > time.time()).values(cancelled=True))
    await db.commit()
    return bool(result.rowcount)
