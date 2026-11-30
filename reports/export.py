import json
from html import escape
from urllib.parse import quote

from scanner.rules import CATALOG


def html_report(result):
    def e(value):
        return escape(str(value), quote=True)

    summary = result["summary"]
    rows = "".join(
        f"<article><h3>{e(f['id'])} · {e(f['title'])}</h3><p>{e(f['severity'])} · {e(f['confidence'])} confidence · "
        f"{e(f['file'])}:{e(f['line'] or '—')} · {e(f['resource'])}</p><p>{e(f['description'])}</p>"
        f"<code>{e(f['evidence'])}</code><p><b>Impact</b> {e(f['impact'])}</p>"
        f"<p><b>Recommended change</b> {e(f['remediation'])}</p><pre>{e(f['example'])}</pre>"
        f"<p>{e(f['principle'])}</p></article>"
        for f in result["findings"]
    )

    def listing(entries):
        return "<ul>" + "".join(f"<li>{e(v)}</li>" for v in entries) + "</ul>"

    coverage = [f"{k} · {v} evaluation(s)" for k, v in result["rules_executed"].items()]
    diagnostics = [d["file"] + " — " + d["message"] for d in result["diagnostics"]]
    return (
        f'<!doctype html><html lang="en"><meta charset="utf-8"><title>CloudFence scan {e(result["id"])}</title>'
        "<style>body{font:16px/1.55 system-ui;color:#193339;background:#f5f8f8;max-width:940px;margin:3rem auto;padding:0 1rem}"
        "article,details{background:white;border:1px solid #cad8d8;padding:1rem 1.4rem;margin:1rem 0;border-radius:8px}"
        "h1,h2,h3{line-height:1.2}pre,code{white-space:pre-wrap;overflow-wrap:anywhere}pre{background:#edf3f3;padding:1rem}</style>"
        f"<main><h1>CloudFence security report</h1><p>{e(result['id'])} · {e(result['created_at'])} · {e(result['mode'])}</p>"
        f"<h2>Risk score {summary['risk_score']}/100</h2><p>{summary['total']} findings</p>"
        + listing(f"{k} · {v}" for k, v in summary["by_severity"].items())
        + "<details><summary>Files and rule evaluations</summary>"
        + listing(result["files"])
        + listing(coverage)
        + "</details>"
        + "<h2>Coverage notes</h2>"
        + listing(diagnostics + result["limitations"])
        + "<h2>Findings</h2>"
        + (rows or "<p>No findings recorded.</p>")
        + "</main></html>"
    )


def sarif(result, uri_prefix=""):
    levels = {
        "Critical": "error",
        "High": "error",
        "Medium": "warning",
        "Low": "note",
        "Informational": "note",
    }
    ids = sorted(set(result["rules_executed"]) | {f["id"] for f in result["findings"]})
    rules = [
        {
            "id": k,
            "shortDescription": {"text": CATALOG[k].title},
            "fullDescription": {"text": CATALOG[k].description},
            "help": {"text": CATALOG[k].remediation},
            "properties": {"tags": ["security", CATALOG[k].category.lower()]},
        }
        for k in ids
    ]
    results = []
    for f in result["findings"]:
        loc = {"artifactLocation": {"uri": quote(uri_prefix + f["file"], safe="/")}}
        if f["line"]:
            loc["region"] = {"startLine": f["line"]}
        results.append(
            {
                "ruleId": f["id"],
                "level": levels[f["severity"]],
                "message": {"text": f"{f['resource']}: {f['evidence']} {f['impact']} {f['remediation']}"},
                "locations": [{"physicalLocation": loc}],
                "partialFingerprints": {"cloudfence/v1": f["fingerprint"]},
                "properties": {
                    "severity": f["severity"],
                    "example": f["example"],
                    "confidence": f["confidence"],
                },
            }
        )
    meta = {
        k: result[k]
        for k in (
            "id",
            "created_at",
            "files",
            "mode",
            "rules_executed",
            "summary",
            "diagnostics",
            "limitations",
        )
    }
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {"driver": {"name": "CloudFence", "semanticVersion": "1.0.0", "rules": rules}},
                "properties": {"scan": meta},
                "results": results,
            }
        ],
    }


def render(result, fmt, uri_prefix=""):
    if fmt == "html":
        return html_report(result), "text/html"
    if fmt == "sarif":
        return json.dumps(sarif(result, uri_prefix), indent=2), "application/sarif+json"
    if fmt == "json":
        return json.dumps(result, indent=2), "application/json"
    raise ValueError("Unknown report format.")
