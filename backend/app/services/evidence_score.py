"""Completeness of stored review material. Never a probability or a verdict."""


def evidence_score(finding, *, revision: str, linked: bool) -> dict:
    checks = {
        "location": bool((finding.file_path or "").strip() and (finding.line_start or 0) > 0),
        "snippet": bool((finding.code_snippet or "").strip()),
        "revision": bool(revision),
        "linked": linked,
    }
    return {"score": 25 * sum(checks.values()), "checks": checks}
