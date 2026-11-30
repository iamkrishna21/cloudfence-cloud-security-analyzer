import os
from collections import Counter

import httpx
import plotly.graph_objects as go
import streamlit as st

from reports.export import render
from scanner.parsers import supported
from scanner.remediation import review_patch
from scanner.risk_scoring import WEIGHTS

COLORS = {
    "Critical": "#a22e45",
    "High": "#ce663b",
    "Medium": "#bc902a",
    "Low": "#437a99",
    "Informational": "#78918f",
}


def api(method, path, **kwargs):
    base = os.getenv("CLOUDFENCE_API", "http://127.0.0.1:8000")
    try:
        r = httpx.request(method, base + path, timeout=180 if path == "/aws/inspect" else 45, **kwargs)
        r.raise_for_status()
        return r.json()
    except httpx.HTTPStatusError as exc:
        try:
            detail = exc.response.json().get("detail")
        except ValueError:
            detail = None
        raise RuntimeError(detail or f"API returned HTTP {exc.response.status_code}.") from None
    except httpx.RequestError:
        raise RuntimeError(
            "Cannot reach the CloudFence API. Start the API process and check CLOUDFENCE_API."
        ) from None


def style():
    st.html("""<style>
    .stApp {font-family:Inter,-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif}
    [data-testid=stSidebar]{background:#142e35}
    [data-testid=stSidebar] [data-testid=stMarkdownContainer], [data-testid=stSidebar] label,
    [data-testid=stSidebar] p {color:#d4e2e3!important}
    [data-testid=stSidebar] [role=radiogroup] {gap:2px}
    [data-testid=stSidebar] [role=radiogroup] label {padding:5px 7px;border-radius:5px}
    [data-testid=stSidebar] label:has(input:checked){background:#285055}
    [data-testid=stSidebar] hr{border-color:#315256}
    .brand {display:flex;align-items:center;gap:12px;color:white;font-size:1.5rem;font-weight:670;letter-spacing:-.04em;margin-bottom:24px}
    .brandmark{font:700 .84rem monospace;color:#103832;background:#96d9be;padding:11px 8px;border-radius:7px;letter-spacing:0}
    .block-container {max-width:1360px;padding-top:3rem}
    h1,h2,h3 {letter-spacing:-.035em}
    [data-testid=stMetric]{padding:14px 18px;background:white;border:1px solid #d6e0e1;border-radius:8px}
    [data-testid=stMetricValue] {font-variant-numeric:tabular-nums}
    </style>""")


def show_plot(fig, height=235):
    fig.update_layout(
        height=height,
        margin=dict(t=8, r=20, l=12, b=24),
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font=dict(color="#355057", size=12),
        showlegend=False,
    )
    fig.update_yaxes(automargin=True)
    fig.update_xaxes(automargin=True)
    st.plotly_chart(fig, width="stretch", config={"displayModeBar": False}, theme=None)


def export(result):
    fmt = st.selectbox("Report format", ["html", "json", "sarif"], key="export_format")
    data, mime = render(result, fmt)
    st.download_button("Download report", data, f"cloudfence-{result['id'][:8]}.{fmt}", mime=mime)


def overview(result, history):
    s = result["summary"]
    cols = st.columns(4)
    for c, label, value in zip(
        cols,
        ["Risk score / 100", "Open findings", "Critical findings", "Files or inventories"],
        [s["risk_score"], s["total"], s["by_severity"]["Critical"], len(result["files"])],
    ):
        c.metric(label, value)
    a, b = st.columns(2)
    with a.container(border=True):
        st.subheader("Severity distribution")
        levels = list(WEIGHTS)[::-1]
        values = [s["by_severity"][k] for k in levels]
        fig = go.Figure(
            go.Bar(
                y=levels,
                x=values,
                orientation="h",
                marker_color=[COLORS[k] for k in levels],
                text=values,
                textposition="outside",
                cliponaxis=False,
                hovertemplate="%{y}: %{x}<extra></extra>",
            )
        )
        fig.update_xaxes(range=[0, max(values + [1]) * 1.18], showgrid=False, visible=False)
        show_plot(fig)
    with b.container(border=True):
        st.subheader("Findings by category")
        counts = Counter(f["category"] for f in result["findings"])
        if counts:
            labels, vals = zip(*counts.most_common())
            fig = go.Figure(
                go.Bar(x=labels, y=vals, marker_color="#258577", hovertemplate="%{x}: %{y}<extra></extra>")
            )
            fig.update_yaxes(gridcolor="#e4ebeb", rangemode="tozero", dtick=1 if max(vals) < 8 else None)
            show_plot(fig)
        else:
            st.info("No findings in this scan.")
    st.subheader("Most affected resources")
    if s["top_resources"]:
        st.dataframe(s["top_resources"], hide_index=True, width="stretch")
    else:
        st.caption("No affected resources.")
    st.subheader("Most common weaknesses")
    if s["top_weaknesses"]:
        st.dataframe(s["top_weaknesses"], hide_index=True, width="stretch")
    else:
        st.caption("No weaknesses recorded.")
    with st.expander("Export this scan"):
        export(result)


def scan_page(root):
    mode = st.radio("Source", ["Upload files", "Bundled examples", "AWS account"], horizontal=True)
    if mode == "AWS account":
        if not api("GET", "/health")["aws_enabled"]:
            st.info("Enable CLOUDFENCE_AWS_ENABLED=true on the API host to use its AWS profile.")
            return
        region = st.text_input("AWS region", "us-east-1")
        services = st.multiselect(
            "Services", ["s3", "ec2", "rds", "iam"], default=["s3", "ec2", "rds", "iam"]
        )
        if st.button("Inspect account", type="primary", disabled=not services):
            with st.spinner("Reading AWS configuration…"):
                finish(api("POST", "/aws/inspect", json={"region": region, "services": services}))
        return
    files = []
    if mode == "Bundled examples":
        choice = st.selectbox("Configuration set", ["vulnerable", "secure"])
        folder = root / "examples" / choice
        files = [
            {"path": p.name, "content": p.read_text()}
            for p in sorted(folder.iterdir())
            if p.is_file() and supported(p.name)
        ]
        st.caption(" · ".join(f["path"] for f in files))
    else:
        uploads = st.file_uploader(
            "Terraform, CloudFormation or Dockerfiles",
            accept_multiple_files=True,
            help="Up to 100 UTF-8 files. 256 KiB per file and 2 MiB total.",
        )
        for f in uploads:
            if not supported(f.name) or f.size > 262144:
                st.error("Choose a supported file within the 256 KiB limit.")
                return
            try:
                files.append({"path": f.name, "content": f.getvalue().decode("utf-8")})
            except UnicodeError:
                st.error("Choose UTF-8 text files.")
                return
    scope = st.checkbox(
        "These files describe the complete account inventory", help="Enables the missing CloudTrail check."
    )
    if st.button("Run security scan", type="primary", disabled=not files):
        with st.spinner("Evaluating configuration…"):
            finish(api("POST", "/scan", json={"files": files, "account_scope": scope}))


def finish(result):
    st.session_state["scan_id"] = result["id"]
    st.success(f"Saved scan {result['id'][:8]} with {result['summary']['total']} findings.")
    st.button("Open overview", on_click=lambda: st.session_state.update(page="Security Overview"))


def details(result, remediation=False, findings=None):
    rows = result["findings"] if findings is None else findings
    if not rows:
        st.info("No findings match this view.")
        return
    by_id = {f["fingerprint"]: f for f in rows}
    key = st.selectbox(
        "Review finding",
        by_id.keys(),
        format_func=lambda k: f"{by_id[k]['id']} · {by_id[k]['title']} · {by_id[k]['resource']}",
    )
    f = by_id[key]
    with st.container(border=True):
        st.caption(
            f"{f['severity'].upper()}  /  {f['category'].upper()}  /  {f['confidence'].upper()} CONFIDENCE"
        )
        st.subheader(f["title"])
        st.text(f"{f['file']}:{f['line'] or '—'}  ·  {f['resource']}")
        st.write(f["description"])
        st.code(f["evidence"], language=None)
        st.markdown("**Impact**")
        st.write(f["impact"])
        st.markdown("**Recommended change**")
        st.write(f["remediation"])
        st.code(f["example"], language=None)
        st.caption(f"Security principle · {f['principle']}")
        if remediation:
            st.caption(
                "This patch edits one verified scalar."
                if f["patch"]
                else "This patch adds a review note with a reference example."
            )
            st.download_button(
                "Download review patch", review_patch(f), f"{f['id']}-{key[:8]}.patch", "text/x-diff"
            )


def explorer(result, category):
    left, right = st.columns([2, 1])
    search = left.text_input("Search file, resource, rule or title").casefold()
    levels = right.multiselect("Severity", list(WEIGHTS), placeholder="All severities")
    rows = [
        f
        for f in result["findings"]
        if (not category or f["category"] == category)
        and (not levels or f["severity"] in levels)
        and search in " ".join(f[k] for k in ("file", "resource", "id", "title")).casefold()
    ]
    if rows:
        st.caption(f"{len(rows)} matching findings")
        st.dataframe(
            [{k: f[k] for k in ("severity", "id", "title", "file", "line")} for f in rows],
            hide_index=True,
            width="stretch",
        )
    details(result, findings=rows)


def history_page(history):
    if not history:
        st.info("Scan history is empty.")
        return
    st.caption("Latest 200 scans. Compare runs with equivalent inputs and scope.")
    modes = st.multiselect("Scan mode", ["static", "aws"])
    history = [h for h in history if not modes or h["mode"] in modes]
    if not history:
        st.info("No scans match the selected modes.")
        return
    ordered = list(reversed(history))
    fig = go.Figure(
        go.Scatter(
            x=[h["created_at"] for h in ordered],
            y=[h["risk_score"] for h in ordered],
            mode="lines+markers",
            line=dict(color="#087668"),
            name="Risk score",
        )
    )
    fig.update_yaxes(title="Risk score", range=[0, 101], gridcolor="#e1e8e8")
    show_plot(fig)
    st.dataframe(history, hide_index=True, width="stretch")


def settings():
    st.write("Find security weaknesses before they reach production.")
    st.write(
        "CloudFence evaluates literal infrastructure settings and records redacted findings in local SQLite."
    )
    st.metric("Available rules", len(api("GET", "/rules")))
    st.write("AWS inspection is " + ("enabled." if api("GET", "/health")["aws_enabled"] else "disabled."))
    with st.expander("Scoring methodology"):
        st.write(
            "Critical 40, High 16, Medium 6, Low 2, Informational 0. Score = round(100 × (1 − exp(−weighted points / 50)))."
        )
    with st.expander("Coverage and limitations"):
        st.write(
            "Terraform resources, CloudFormation JSON/YAML and the final Docker stage. Dynamic values, external modules and account inheritance can change the effective configuration."
        )
        st.write(
            "AWS reads bucket controls, security groups, EBS volumes, RDS instances and customer-managed IAM policy versions using the API host credential chain."
        )
