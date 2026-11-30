from collections import Counter
from dataclasses import asdict
from datetime import datetime, timezone
from hashlib import sha256
from uuid import uuid4

from lark.exceptions import LarkError
from yaml import YAMLError

from scanner.parsers import parse, validate_files
from scanner.types import Resource


def fingerprint(rule_id, path, resource):
    return sha256(f"{rule_id}\\0{path}\\0{resource}".encode()).hexdigest()[:32]


def scan(files, account_scope=False):
    from scanner.remediation import safe_patch
    from scanner.risk_scoring import summarize
    from scanner.rules import CATALOG, assess
    from scanner.secret_detection import detect, detect_defaults, scrubber

    files = list(files)
    validate_files(files)
    findings, diagnostics, resources, complete = {}, [], [], []
    checked = Counter()
    secret_hits = {p: detect(p, s) for p, s in files}
    for path, source in files:
        try:
            parsed = parse(path, source)
        except (
            ValueError,
            TypeError,
            KeyError,
            IndexError,
            OverflowError,
            RecursionError,
            YAMLError,
            LarkError,
        ):
            diagnostics.append(
                {
                    "file": path,
                    "message": "Could not parse this file. Check syntax, limits and supported constructs.",
                }
            )
            continue
        secret_hits[path].extend(detect_defaults(parsed.data, source, secret_hits[path]))
        resources.extend(parsed.resources)
        if parsed.infrastructure:
            complete.append(path)
        diagnostics.extend({"file": path, "message": m} for m in parsed.diagnostics)
    redact = scrubber(secret_hits)
    diagnostics = [dict(d, file=redact(d["file"])) for d in diagnostics]
    sources = dict(files)

    def record(rule_id, resource, evidence, line=None, patch=None):
        rule = CATALOG[rule_id]
        path, address = redact(resource.path), redact(resource.address)
        key = fingerprint(rule_id, path, address)
        if key in findings:
            return
        findings[key] = dict(
            **asdict(rule),
            fingerprint=key,
            file=path,
            resource=address,
            line=line or resource.line,
            evidence=evidence,
            patch=patch,
        )

    for path, source in files:
        hits = secret_hits[path]
        for rid in ("SEC-01", "SEC-02", "SEC-03", "SEC-04"):
            checked[rid] += 1
        for rid, line, label, _ in hits:
            record(
                rid,
                Resource("assignment", f"{label}@{line}", {}, path, line, ""),
                "Literal value present • [REDACTED]",
            )

    def evaluate(rid, resource, triggered, evidence, line=None):
        checked[rid] += 1
        if triggered:
            patch = safe_patch(rid, resource, sources.get(resource.path, ""), redact(resource.path))
            record(rid, resource, evidence, line, patch)

    assess(resources, evaluate)
    if account_scope and complete and not diagnostics:
        anchor = Resource("scope", "submitted_inventory", {}, sorted(complete)[0], None, "scope")
        evaluate(
            "LOG-01",
            anchor,
            not any(r.kind in {"aws_cloudtrail", "AWS::CloudTrail::Trail"} for r in resources),
            "No trail resource in the declared complete inventory.",
        )
    ranked = sorted(findings.values(), key=lambda f: (f["file"], f["line"] or 0, f["id"], f["resource"]))
    return {
        "id": str(uuid4()),
        "created_at": datetime.now(timezone.utc).isoformat(),
        "mode": "static",
        "files": [redact(p) for p, _ in files],
        "account_scope": account_scope,
        "rules_executed": dict(sorted(checked.items())),
        "findings": ranked,
        "summary": summarize(ranked),
        "diagnostics": diagnostics,
        "limitations": [
            "Static declarations only. External modules, inherited controls, expressions and account defaults can change effective security.",
            "Resource-level locations identify the declaration. Secret checks use assignment or token locations.",
            "A zero score describes the observed findings within this scan's coverage.",
        ],
    }
