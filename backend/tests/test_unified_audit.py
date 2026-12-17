import asyncio
import unittest
from unittest.mock import patch

from app.config import settings
from app.models import AuditRun, Project, ScanTask, ScanSource, ScanStatus
from app.services import scan_runtime, scan_service, deep_audit_worker as worker
from app.services import deep_audit_service as deep
from tests import test_audit_skills as fixtures


class UnifiedTests(unittest.IsolatedAsyncioTestCase):
    asyncSetUp = fixtures.SkillApiTests.asyncSetUp
    asyncTearDown = fixtures.SkillApiTests.asyncTearDown
    install = fixtures.SkillApiTests.install

    async def test_upload_versions_keep_distinct_options(self):
        import io
        import json
        import zipfile
        payload = io.BytesIO()
        with zipfile.ZipFile(payload, "w") as package:
            package.writestr("demo/app.py", "print(1)")
        self.enterContext(patch.object(settings, "uploads_dir", self.root / "uploads"))
        self.enterContext(patch.object(scan_service, "async_session", self.factory))
        ref = await self.install()
        url = "/api/scans/upload"
        versions = []
        for opts in ({"skills": [ref], "auto": True}, {"skills": [], "auto": False}):
            result = await self.client.post(url, files={"file": ("demo.zip", payload.getvalue())},
                data={"name": "demo", "ai_audit": json.dumps(opts)})
            self.assertEqual(result.status_code, 200, result.text)
            task = result.json()
            url = f"/api/projects/{task['project_id']}/scans/upload"
            versions.append((task["id"], opts))
        for sid, expected in versions:
            response = await self.client.get(f"/api/ai-audit/settings?scan_id={sid}")
            self.assertEqual(response.json()["layers"]["scan"], expected)

    async def test_layers(self):
        ref = await self.install()
        sid = self.scan_ids["safe"]
        async with self.factory() as db:
            project = Project(name="Example", source_type=ScanSource.UPLOAD)
            db.add(project)
            await db.flush()
            (await db.get(ScanTask, sid)).project_id = project.id
            await db.commit()
        url = "/api/ai-audit/defaults"
        with patch.dict(fixtures.app.dependency_overrides, {fixtures.require_admin: lambda: {"role": "admin"}}):
            self.assertEqual((await self.client.put(url, json={"skills":[ref]})).status_code, 200)
            result = await self.client.put(url+f"?project_id={project.id}", json={"auto":True})
            self.assertEqual(result.json()["effective"]["skills"], [ref])
        url = f"/api/scans/{sid}/ai-audit/settings"
        result = await self.client.put(url, json={"skills":[], "auto":False})
        self.assertEqual(result.json()["effective"]["skills"], [])
        self.assertFalse(result.json()["effective"]["auto"])
        self.assertEqual((await self.client.put(url, json={"team_id":"missing"})).status_code, 400)
        result = await self.client.put(url, json={})
        self.assertEqual(result.json()["sources"]["auto"], "project")
        self.assertEqual(result.json()["effective"]["skills"], [ref])

    async def test_automatic(self):
        ref = await self.install()
        sid = self.scan_ids["safe"]
        self.enterContext(patch.object(settings,"llm_api_key","test-key"))
        self.enterContext(patch.object(scan_service,"async_session",self.factory))
        self.enterContext(patch.object(worker, "chat_completion_with_usage", side_effect=[
            ('{"action":"tool","tool":"read_file","arguments":{"path":"app.py","start_line":1,"end_line":20}}',
             {"prompt_tokens":10, "completion_tokens":5}),
            ('{"action":"finish","findings":[]}', {"prompt_tokens":10, "completion_tokens":5}),
        ]))
        with patch.dict(fixtures.app.dependency_overrides, {fixtures.require_admin: lambda: {"role":"admin"}}):
            team = await self.client.post("/api/ai-audit/teams",json={"name":"QA","workers":["acceptance-worker"]})
            self.assertEqual(team.status_code,200,team.text)
        opts = {"auto":True,"skills":[ref],"team_id":team.json()["id"]}
        url = f"/api/scans/{sid}/ai-audit/"
        saved = await self.client.put(url+"settings", json=opts)
        self.assertEqual(saved.status_code,200,saved.text)
        preview = await self.client.post(url+"preview",json=opts)
        self.assertEqual(preview.status_code,200,preview.text)
        self.assertEqual(preview.json()["tasks"][0]["agent_id"],"acceptance-worker")
        async with self.factory() as db:
            (await db.get(ScanTask,sid)).status = ScanStatus.SCANNING
            await db.commit()
        result = await asyncio.wait_for(scan_runtime.schedule_scan_pipeline(sid,scan_service.run_configured_audit(sid)),15)
        history = (await self.client.get(f"/api/scans/{sid}/audit-runs")).json()
        self.assertTrue(history, result)
        self.assertEqual(history[0]["status"],"completed",history)
        async with self.factory() as db:
            run = await db.get(AuditRun,history[0]["id"])
            snapshot = deep._loads(run.config_snapshot,{})["audit_config"]
            self.assertEqual(snapshot["trigger"],"automatic")
            self.assertEqual(snapshot["settings"]["skills"],[ref])
            self.assertEqual(snapshot["team"]["name"],"QA")
            self.assertEqual(await scan_service._scan_resume_target(db, await db.get(ScanTask, sid)), "existing")

    async def test_budget_defaults_and_scan_override(self):
        path = "/api/deep-audit/settings"
        limits = (await self.client.get(path + "?include_defaults=true")).json()
        self.assertEqual(limits["default_rounds"], 30)
        limits.update(default_rounds=7, max_llm_rounds=10)
        self.assertEqual((await self.client.put(path, json=limits)).json(), limits)
        self.assertEqual((await self.client.get(path)).json(), limits)
        for options, expected, source in [({}, 7, "system"), ({"rounds": 12}, 10, "scan")]:
            result = (await self.client.post("/api/ai-audit/check", json=options)).json()
            self.assertEqual(result["limits"]["rounds"], expected)
            self.assertEqual(result["sources"]["rounds"], source)
        limits["default_rounds"] = 81
        self.assertEqual((await self.client.put(path, json=limits)).status_code, 422)

    async def test_check_preview_and_start_share_limits(self):
        sid = self.scan_ids["safe"]
        ref = await self.install()
        opts = {"skills": [ref], "rounds": 80, "seconds": 3600, "max_tasks": 50}
        with patch.object(settings, "llm_api_key", "test-key"), patch.object(
                settings, "deep_audit_max_llm_rounds", 9):
            result = await self.client.post("/api/ai-audit/check", json=opts)
            self.assertEqual(result.status_code, 200, result.text)
            summary = result.json()
            self.assertEqual(summary["limits"]["rounds"], 9)
            self.assertEqual(summary["round_budget"], {"requested": 80, "ceiling": 9})
            self.assertEqual(summary["planning"], "skill")
            self.assertNotIn("instructions", summary)
            url = f"/api/scans/{sid}/"
            preview = await self.client.post(url+"ai-audit/preview", json=opts)
            self.assertEqual(preview.json()["config"]["revision"], summary["revision"])
            self.assertEqual(preview.json()["budget"]["max_iterations"], 9)
            with patch.object(settings, "deep_audit_max_llm_rounds", 8):
                start = await self.client.post(url+"llm-audit", json={
                    "ai_audit": opts, "expected_config": summary["revision"]})
                self.assertEqual(start.status_code, 400)
                self.assertIn("重新预览", start.json()["detail"])
                self.assertEqual((await self.client.get(url+"audit-runs")).json(), [])

    async def test_draft_validation_matches_save(self):
        ref = await self.install()
        sid = self.scan_ids["safe"]
        for opts in ({"skills":[ref,ref]}, {"team_id":"unknown"}, {"paths":["../outside"]}):
            check = await self.client.post("/api/ai-audit/check", json=opts)
            save = await self.client.put(f"/api/scans/{sid}/ai-audit/settings", json=opts)
            self.assertEqual(check.status_code, 400)
            self.assertEqual(check.json(), save.json())

    async def test_builtin_preview(self):
        sid = self.scan_ids["safe"]
        with patch.object(settings,"llm_api_key","test-key"):
            url = f"/api/scans/{sid}/"
            opts = {"skills":[], "rounds":7}
            plan = await self.client.post(url+"ai-audit/preview",json=opts)
            self.assertEqual(plan.status_code,200,plan.text)
            self.assertEqual(plan.json()["budget"]["max_iterations"],7)
            with patch.object(worker, "chat_completion_with_usage", return_value=(
                    '{"action":"finish","findings":[]}', {"prompt_tokens":10, "completion_tokens":5})):
                start = await self.client.post(url+"llm-audit", json={"ai_audit":opts, "plan_id":plan.json()["plan_id"],
                    "expected_config":plan.json()["config"]["revision"]})
                self.assertEqual(start.status_code,200,start.text)
                job = deep._active_runs.get(start.json()["run_id"])
                if job:
                    await asyncio.wait_for(asyncio.shield(job),15)
