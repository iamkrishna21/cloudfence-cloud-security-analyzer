from collections import Counter
from math import exp

WEIGHTS = {"Critical": 40, "High": 16, "Medium": 6, "Low": 2, "Informational": 0}


def summarize(findings):
    severity = Counter(f["severity"] for f in findings)
    points = sum(weight * severity[level] for level, weight in WEIGHTS.items())
    resources = Counter((f["file"], f["resource"]) for f in findings)
    rules = Counter((f["id"], f["title"]) for f in findings)
    return {
        "total": len(findings),
        "by_severity": {s: severity[s] for s in WEIGHTS},
        "risk_score": round(100 * (1 - exp(-points / 50))),
        "weighted_points": points,
        "top_resources": [
            {"file": path, "resource": name, "count": count}
            for (path, name), count in resources.most_common(10)
        ],
        "top_weaknesses": [
            {"id": rid, "title": title, "count": count} for (rid, title), count in rules.most_common(10)
        ],
    }
