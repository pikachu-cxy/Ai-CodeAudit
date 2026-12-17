import asyncio
import json
import unittest
from unittest.mock import patch

from sqlalchemy import select

from app.config import settings
from app.models import AgentDefinition, AuditLease, AuditPlan, AuditRun, Finding, ReviewStatus
from app.services import audit_advisory, audit_workflow, deep_audit_service as service
from app.services import deep_audit_worker as worker
from tests import test_audit_skills as fixtures


class WorkflowTests(unittest.IsolatedAsyncioTestCase):
    asyncSetUp = fixtures.SkillApiTests.asyncSetUp
    asyncTearDown = fixtures.SkillApiTests.asyncTearDown
    install = fixtures.SkillApiTests.install

    async def wait_run(self, rid):
        task = service._active_runs.get(rid)
        if task:
            await asyncio.wait_for(asyncio.shield(task), 15)

    async def test_preview_is_reused_and_stale_plan_rejected(self):
        scan = self.scan_ids["vuln"]
        url = f"/api/scans/{scan}/deep-audit"
        body = {"max_tasks": 1}
        response = await self.client.post(url + "/plan", json=body)
        self.assertEqual(response.status_code, 200, response.text)
        plan = response.json()
        body["plan_id"] = plan["plan_id"]
        changed = await self.client.post(url + "/runs", json={**body, "max_tasks": 2})
        self.assertEqual(changed.status_code, 400, changed.text)
        with patch.object(service, "generate_plan", side_effect=AssertionError("replanned")) as planner:
            result = await self.client.post(url + "/runs", json=body)
            self.assertEqual(result.status_code, 201, result.text)
            rid = result.json()["run"]["id"]
            await self.wait_run(rid)
            planner.assert_not_called()
        summary = (await self.client.get(f"/api/deep-audit/runs/{rid}")).json()
        self.assertEqual(summary["run"]["status"], "completed", summary)
        from app.services.tool_log_redaction import redact_text
        self.assertEqual([x["goal"] for x in summary["tasks"]], [redact_text(x["goal"]) for x in plan["tasks"]])
        async with self.factory() as db:
            saved = await db.get(AuditPlan, plan["plan_id"])
            saved.expires_at = 0
            await db.commit()
        self.assertEqual((await self.client.post(url + "/runs", json=body)).status_code, 400)

    async def test_exclusive_lease_and_owner_scoped_release(self):
        scan = self.scan_ids["vuln"]
        async with self.factory() as db:
            owner = await audit_workflow.claim(db, scan, "endpoint")
            await db.commit()
        async with self.factory() as db:
            with self.assertRaisesRegex(ValueError, "执行中"):
                await audit_workflow.claim(db, scan, "skill_audit")
            lease = await db.get(AuditLease, scan)
            lease.expires_at = 0
            await db.commit()
            new = await audit_workflow.claim(db, scan, "skill_audit", 51)
            await db.commit()
        await audit_workflow.release(self.factory, owner)
        async with self.factory() as db:
            self.assertEqual(await audit_workflow.live_ids(db, scan), {51})
            self.assertTrue(await audit_workflow.signal(db, 51))
            self.assertTrue((await db.get(AuditLease, scan)).cancelled)
        await audit_workflow.release(self.factory, new)

    async def test_skill_roles_advisory_and_reuse(self):
        scan = self.scan_ids["vuln"]
        ref = await self.install()
        async with self.factory() as db:
            for role in ("worker", "reviewer", "reporter"):
                db.add(AgentDefinition(slug="custom-" + role, name=role, role=role,
                    system_prompt="PRIVATE-" + role, model_override=role + "-model",
                    max_tokens=50000, max_tool_rounds=5))
            await db.commit()
        url = f"/api/scans/{scan}/llm-audit"
        body = {"skills": [ref], "worker_slugs": ["custom-worker"],
                "reviewer_slug": "custom-reviewer", "reporter_slug": "custom-reporter"}
        usage = {"prompt_tokens": 50, "completion_tokens": 20}

        async def model(messages, **kwargs):
            self.assertEqual(kwargs["model"], "worker-model")
            self.assertIn("PRIVATE-worker", str(messages))
            if messages[-1]["content"].startswith("请开始"):
                return json.dumps({"action": "tool", "tool": "read_file",
                    "arguments": {"path": "app.py", "start_line": 1, "end_line": 10}}), usage
            return json.dumps({"action": "finish", "findings": [
                {"file": "app.py", "line_start": 1, "title": "Review"}]}), usage

        async def advisory(messages, **kwargs):
            fact = json.loads(messages[-1]["content"])["records"][0]["fact"]
            if attempt and kwargs["model"] == "reviewer-model":
                fact = -1
            return json.dumps({"text": "advice", "facts": [fact]}), usage

        with patch.object(settings, "llm_api_key", "test-key"), patch.object(
            worker, "chat_completion_with_usage", side_effect=model), patch.object(
                audit_advisory, "chat_completion_with_usage", side_effect=advisory):
            invalid = await self.client.post(url, json={**body, "reviewer_slug": "custom-worker"})
            self.assertEqual(invalid.status_code, 400)
            for attempt in range(2):
                response = await self.client.post(url, json=body)
                self.assertEqual(response.status_code, 200, response.text)
                rid = response.json()["run_id"]
                await self.wait_run(rid)
                history = (await self.client.get(f"/api/scans/{scan}/audit-runs")).json()[0]
                self.assertEqual(history["status"], "partial" if attempt else "completed", history)
                self.assertEqual(history["advisory"]["reviewer"]["status"], "failed" if attempt else "completed")
                self.assertEqual(history["advisory"]["reporter"]["status"], "completed")
                self.assertEqual(history["results"][0]["added"], 1 - attempt)
                summary = await self.client.get(f"/api/deep-audit/runs/{rid}")
                self.assertNotIn("PRIVATE-", summary.text)
                async with self.factory() as db:
                    run = await db.get(AuditRun, rid)
                    role = json.loads(run.config_snapshot)["lineup"]["workers"][0]
                    self.assertEqual(role["policy"]["max_llm_rounds"], 5)
                    self.assertEqual((await db.scalar(select(Finding))).review_status, ReviewStatus.UNREVIEWED)
