import asyncio
import io
import json
import stat
import unittest
import zipfile
from unittest.mock import patch

from sqlalchemy import select, text

from app.config import settings
from app.dependencies.auth import require_admin
from app.main import app
from app.models import AiVerdict, AuditRun, AuditSkillDefinition, Finding, ReviewStatus
from app.services import audit_skill_service as skills, deep_audit_service as deep, deep_audit_worker as worker
from tests import test_deep_audit as fixtures


def bundle(instructions="Check SQL input paths", version="1.0.0", **attachments):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as archive:
        archive.writestr("method/SKILL.md", "---\nname: sql-check\ndescription: Check SQL injection\n---\n" + instructions)
        archive.writestr("method/audit.yaml", f"id: sql-check\nversion: {version}\n")
        for path, content in attachments.items():
            archive.writestr("method/" + path, content)
    return stream.getvalue()


class PackageTests(unittest.TestCase):
    def test_large_reference_is_paged_and_scripts_are_storage_only(self):
        package = skills.parse_bundle(bundle(**{
            "guide.md": "A" * 100000 + "needle", "example.py": "SCRIPT",
            "image.md": b"\x00abc"}), "method.zip")[0]
        files = package["files"]
        self.assertEqual(list(package["references"]), ["guide.md"])
        self.assertNotIn("needle", skills.skill_prompt(package, "stable"))
        self.assertIn("guide.md", skills.document_page(files, "search_skill_files", {"query": "needle"}))
        self.assertNotIn("example.py", skills.document_page(files, "list_skill_files", {}))
        self.assertNotIn("SCRIPT", skills.document_page(files, "read_skill_file", {"path": "example.py"}))
        self.assertIn("needle", skills.document_page(files, "read_skill_file", {"path": "guide.md", "offset": 100000}))

    def test_no_character_limit_for_skill_markdown_or_config(self):
        package = skills.parse_bundle(b"a" * 64001, "SKILL.md")[0]
        self.assertEqual(len(package["instructions"]), 64001)
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, "w") as archive:
            archive.writestr("m/SKILL.md", "---\nname: big\n---\ncheck inputs")
            archive.writestr("m/audit.yaml", "id: big\nversion: 1.0.0\ndescription: " + "x" * 64001 + "\n")
        big = skills.parse_bundle(stream.getvalue(), "big.zip")[0]
        self.assertEqual(big["manifest"]["id"], "big")

    def test_stable_digest_and_plain_markdown_versions(self):
        first = skills.parse_bundle(b"# My method\nCheck inputs", "SKILL.md")[0]
        second = skills.parse_bundle(b"# My method\nCheck inputs", "SKILL.md")[0]
        changed = skills.parse_bundle(b"# My method\nCheck ownership", "SKILL.md")[0]
        self.assertEqual(first["sha256"], second["sha256"])
        self.assertNotEqual(first["manifest"]["version"], changed["manifest"]["version"])

    def test_rejects_traversal_links_duplicates_and_empty_bundles(self):
        for path in ["../SKILL.md", "C:/SKILL.md", "folder\\SKILL.md"]:
            data = io.BytesIO()
            with zipfile.ZipFile(data, "w") as archive:
                entry = zipfile.ZipInfo("placeholder")
                entry.filename = path
                archive.writestr(entry, "data")
            with self.assertRaises(ValueError):
                skills.parse_bundle(data.getvalue(), "skills.zip")
        data = io.BytesIO()
        with zipfile.ZipFile(data, "w") as archive:
            link = zipfile.ZipInfo("SKILL.md")
            link.create_system = 3
            link.external_attr = (stat.S_IFLNK | 0o777) << 16
            archive.writestr(link, "/outside")
        with self.assertRaises(ValueError):
            skills.parse_bundle(data.getvalue(), "skills.zip")
        data = io.BytesIO()
        with zipfile.ZipFile(data, "w") as archive:
            archive.writestr("README.md", "not a skill")
        with self.assertRaises(ValueError):
            skills.parse_bundle(data.getvalue(), "skills.zip")


class SkillApiTests(unittest.IsolatedAsyncioTestCase):
    asyncSetUp = fixtures.DeepAuditTests.asyncSetUp
    asyncTearDown = fixtures.DeepAuditTests.asyncTearDown

    async def install(self, content=None):
        response = await self.client.post("/api/skills/install-bundle", files={
            "file": ("skill.zip", content or bundle(), "application/zip")}, data={"paths": '["method"]'})
        self.assertEqual(response.status_code, 200, response.text)
        ref = {k: response.json()["skills"][0][k] for k in ("id", "version")}
        response = await self.client.patch(f"/api/skills/{ref['id']}/{ref['version']}", json={"enabled": True})
        self.assertEqual(response.status_code, 200, response.text)
        return ref

    async def test_upload_download_version_conflict_and_defaults(self):
        content = bundle(**{"scripts/check.py": "raise RuntimeError('must never execute')", "assets/a.bin": b"\x00\xff"})
        preview = await self.client.post("/api/skills/validate-bundle", files={"file": ("skill.zip", content)})
        self.assertEqual(preview.status_code, 200, preview.text)
        self.assertEqual(preview.json()["skills"][0]["binary_files"], ["assets/a.bin"])
        ref = await self.install(content)
        same = await self.client.post("/api/skills/install", files={"file": ("skill.zip", content)})
        self.assertEqual(same.status_code, 200)
        conflict = await self.client.post("/api/skills/install", files={"file": ("skill.zip", bundle("different"))})
        self.assertEqual(conflict.status_code, 409)
        download = await self.client.get("/api/skills/sql-check/1.0.0/package")
        original_sha = preview.json()["skills"][0]["sha256"]
        self.assertEqual(skills.parse_bundle(download.content, "skill.zip")[0]["sha256"], original_sha)
        with patch.dict(app.dependency_overrides, {require_admin: lambda: {"role": "admin"}}):
            saved = await self.client.put("/api/skills/defaults", json={"skills": [ref]})
            self.assertEqual(saved.status_code, 200, saved.text)
        self.assertEqual((await self.client.get("/api/skills/defaults")).json()["skills"], [ref])
        async with self.factory() as db:
            self.assertEqual(len((await db.scalars(select(AuditSkillDefinition))).all()), 1)

        await self.client.patch("/api/skills/sql-check/1.0.0", json={"enabled": False})
        self.assertEqual((await self.client.get("/api/skills/defaults")).json()["skills"], [])

    async def test_partial_bundle(self):
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, "w") as archive:
            archive.writestr("one/SKILL.md", "valid")
            archive.writestr("one/guide.md", "x" * 100000)
            archive.writestr("two/SKILL.md", " ")
        upload = {"file": ("methods.zip", stream.getvalue())}
        preview = (await self.client.post("/api/skills/validate-bundle", files=upload)).json()
        self.assertEqual(preview["errors"][0]["path"], "two")
        self.assertEqual(preview["skills"][0]["reference_sizes"], {"guide.md": 100000})
        self.assertNotIn("references", preview["skills"][0])
        response = await self.client.post("/api/skills/install-bundle", files=upload, data={"paths": '["one"]'})
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(len((await self.client.get("/api/skills")).json()), 1)

    async def test_custom_method_uses_read_tools_and_persists_existing_finding(self):
        ref = await self.install(bundle("CUSTOM SQL AUDIT METHOD", **{"references/checks.md": "TRACE THE SQL SINK"}))
        calls = 0

        async def model(messages, **kwargs):
            nonlocal calls
            calls += 1
            prompt = json.dumps(messages, ensure_ascii=False)
            self.assertIn("CUSTOM SQL AUDIT METHOD", prompt)
            self.assertNotIn("CUSTOM SQL AUDIT METHOD", messages[0]["content"])
            if calls == 1:
                self.assertNotIn("TRACE THE SQL SINK", prompt)
                return json.dumps({"action": "tool", "tool": "read_skill_file", "arguments": {
                    "path": "references/checks.md"}}), {"prompt_tokens": 20, "completion_tokens": 10}
            self.assertIn("TRACE THE SQL SINK", prompt)
            if calls == 2:
                return json.dumps({"action": "tool", "tool": "read_file", "arguments": {
                    "path": "app.py", "start_line": 1, "end_line": 20}}), {"prompt_tokens": 20, "completion_tokens": 10}
            return json.dumps({"action": "finish", "findings": [{"file": "app.py", "line_start": 1,
                "title": "Review SQL sink", "severity": "HIGH", "description": "User input reaches query"}]}), {
                "prompt_tokens": 20, "completion_tokens": 10}

        scan_id = self.scan_ids["vuln"]
        with patch.object(settings, "llm_api_key", "test-key"), patch.object(worker, "chat_completion_with_usage", side_effect=model):
            response = await self.client.post(f"/api/scans/{scan_id}/llm-audit", json={"skills": [ref]})
            self.assertEqual(response.status_code, 200, response.text)
            run_id = response.json()["run_id"]
            task = deep._active_runs.get(run_id)
            if task:
                await asyncio.wait_for(asyncio.shield(task), 15)
        history = (await self.client.get(f"/api/scans/{scan_id}/audit-runs")).json()
        self.assertEqual(history[0]["status"], "completed", history)
        self.assertEqual(history[0]["results"][0]["added"], 1)
        async with self.factory() as db:
            finding = await db.scalar(select(Finding).where(Finding.scan_id == scan_id))
            self.assertIsNotNone(finding)
            self.assertEqual(finding.review_status, ReviewStatus.UNREVIEWED)
            self.assertEqual(finding.ai_verdict, AiVerdict.PENDING)
            self.assertEqual(finding.tool, "llm")
            self.assertEqual(json.loads(finding.metadata_json)["skill"]["id"], "sql-check")
            run = await db.get(AuditRun, run_id)
            self.assertIn("CUSTOM SQL AUDIT METHOD", run.config_snapshot)
            from app.services.report_service import _finding_source
            self.assertEqual(_finding_source(finding), "llm")
        llm_rows = (await self.client.get(f"/api/scans/{scan_id}/findings?category=llm")).json()
        sast_rows = (await self.client.get(f"/api/scans/{scan_id}/findings?category=sast")).json()
        self.assertEqual(len(llm_rows), 1)
        self.assertEqual(sast_rows, [])
        stats = (await self.client.get(f"/api/scans/{scan_id}/stats")).json()
        self.assertEqual(stats["by_category"]["llm"], 1)
        self.assertEqual(stats["by_category"]["sast"], 0)
        confirmed = await self.client.post(
            f"/api/deep-audit/runs/{run_id}/findings/{llm_rows[0]['id']}/confirm", json={})
        self.assertEqual(confirmed.status_code, 200, confirmed.text)
        self.assertEqual(confirmed.json()["review_status"].lower(), "confirmed")

    async def test_legacy_skill_source_migration_preserves_other_findings(self):
        from app.models import FindingCategory, Severity
        from pathlib import Path

        async with self.factory() as db:
            for rule, metadata in [("skill-old", '{"source":"skill_audit"}'),
                                   ("generic-deep", '{"source":"deep_audit_v1"}'),
                                   ("malformed", 'invalid')]:
                db.add(Finding(scan_id=self.scan_ids["vuln"], rule_id=rule, severity=Severity.HIGH,
                    category=FindingCategory.SAST, tool="deep_audit", metadata_json=metadata,
                    message="Original evidence", file_path="app.py", line_start=1,
                    review_status=ReviewStatus.CONFIRMED, review_note="Keep this review"))
            await db.commit()
        sql = (Path(__file__).parents[1] / 'migrations/sqlite/014_skill_finding_source.sql').read_text()
        async with self.engine.begin() as conn:
            await conn.execute(text(sql))
            await conn.execute(text(sql))
        async with self.factory() as db:
            rows = {row.rule_id: row for row in (await db.scalars(select(Finding))).all()}
            self.assertEqual(rows["skill-old"].tool, "llm")
            self.assertEqual(rows["generic-deep"].tool, "deep_audit")
            self.assertEqual(rows["malformed"].tool, "deep_audit")
            self.assertEqual(rows["skill-old"].review_note, "Keep this review")

    async def test_disabled_skill_and_missing_evidence_do_not_publish_findings(self):
        ref = await self.install()
        with patch.object(settings, "llm_api_key", "test-key"):
            await self.client.patch("/api/skills/sql-check/1.0.0", json={"enabled": False})
            rejected = await self.client.post(f"/api/scans/{self.scan_ids['vuln']}/llm-audit", json={"skills": [ref]})
            self.assertEqual(rejected.status_code, 400)
            await self.client.patch("/api/skills/sql-check/1.0.0", json={"enabled": True})
            async def model(*args, **kwargs):
                return json.dumps({"action": "finish", "findings": [{"file": "app.py", "line_start": 1,
                    "title": "No evidence"}]}), {"prompt_tokens": 10, "completion_tokens": 10}
            with patch.object(worker, "chat_completion_with_usage", side_effect=model):
                response = await self.client.post(f"/api/scans/{self.scan_ids['vuln']}/llm-audit", json={"skills": [ref]})
                self.assertEqual(response.status_code, 200, response.text)
                task = deep._active_runs.get(response.json()["run_id"])
                if task:
                    await asyncio.wait_for(asyncio.shield(task), 15)
        async with self.factory() as db:
            self.assertEqual(list((await db.scalars(select(Finding))).all()), [])

    async def test_connection_failure_is_failed_without_generic_rule_fallback(self):
        ref = await self.install()
        scan_id = self.scan_ids["vuln"]
        with patch.object(settings, "llm_api_key", "test-key"), patch.object(
            worker, "chat_completion_with_usage", side_effect=ConnectionError("unavailable")):
            response = await self.client.post(f"/api/scans/{scan_id}/llm-audit", json={"skills": [ref]})
            self.assertEqual(response.status_code, 200, response.text)
            task = deep._active_runs.get(response.json()["run_id"])
            if task:
                await asyncio.wait_for(asyncio.shield(task), 15)
        result = (await self.client.get(f"/api/scans/{scan_id}/audit-runs")).json()[0]
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["results"][0]["tools"], 0)
        self.assertEqual(result["results"][0]["candidates"], [])

    async def test_multiple_skills_keep_distinct_method_provenance(self):
        first = await self.install(bundle("Check SQL"))
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, "w") as archive:
            archive.writestr("SKILL.md", "---\nname: acl-check\n---\nCheck authorization")
        response = await self.client.post("/api/skills/install", files={"file": ("skill.zip", stream.getvalue())})
        self.assertEqual(response.status_code, 200, response.text)
        second = {k: response.json()[k] for k in ("id", "version")}
        await self.client.patch(f"/api/skills/{second['id']}/{second['version']}", json={"enabled": True})

        async def model(messages, **kwargs):
            if not any("工具 `read_file` 返回" in str(m.get("content")) for m in messages):
                return json.dumps({"action": "tool", "tool": "read_file", "arguments": {
                    "path": "app.py", "start_line": 1, "end_line": 10}}), {"prompt_tokens": 10, "completion_tokens": 10}
            return json.dumps({"action": "finish", "findings": [{"file": "app.py", "line_start": 1,
                "title": "Boundary issue"}]}), {"prompt_tokens": 10, "completion_tokens": 10}

        with patch.object(settings, "llm_api_key", "test-key"), patch.object(worker, "chat_completion_with_usage", side_effect=model):
            response = await self.client.post(f"/api/scans/{self.scan_ids['vuln']}/llm-audit", json={"skills": [first, second]})
            self.assertEqual(response.status_code, 200, response.text)
            task = deep._active_runs.get(response.json()["run_id"])
            if task:
                await asyncio.wait_for(asyncio.shield(task), 15)
        async with self.factory() as db:
            rows = (await db.scalars(select(Finding))).all()
            self.assertEqual({json.loads(row.metadata_json)["skill"]["id"] for row in rows}, {"sql-check", "acl-check"})

    async def test_cancellation_preserves_terminal_run_status(self):
        ref = await self.install()
        started = asyncio.Event()
        release = asyncio.Event()

        async def model(*args, **kwargs):
            started.set()
            await release.wait()
            return '{"action":"finish"}', {"prompt_tokens": 10, "completion_tokens": 10}

        scan_id = self.scan_ids["vuln"]
        with patch.object(settings, "llm_api_key", "test-key"), patch.object(worker, "chat_completion_with_usage", side_effect=model):
            response = await self.client.post(f"/api/scans/{scan_id}/llm-audit", json={"skills": [ref]})
            self.assertEqual(response.status_code, 200, response.text)
            run_id = response.json()["run_id"]
            await asyncio.wait_for(started.wait(), 5)
            cancelled = await self.client.post(f"/api/scans/{scan_id}/llm-audit/cancel")
            self.assertEqual(cancelled.status_code, 200, cancelled.text)
            release.set()
            task = deep._active_runs.get(run_id)
            if task:
                await asyncio.wait_for(asyncio.shield(task), 15)
        history = (await self.client.get(f"/api/scans/{scan_id}/audit-runs")).json()
        self.assertEqual(history[0]["status"], "cancelled")
