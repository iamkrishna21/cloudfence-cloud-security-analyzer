import sys
from pathlib import Path

import streamlit as st

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from frontend.console import api, details, explorer, history_page, overview, scan_page, settings, style  # noqa: E402

st.set_page_config(
    page_title="CloudFence · Security console", page_icon="▣", layout="wide", initial_sidebar_state="expanded"
)
style()
pages = [
    "Security Overview",
    "Scan Infrastructure",
    "Findings Explorer",
    "IAM Security",
    "Network Security",
    "Storage Security",
    "Secrets Detection",
    "Remediation Center",
    "Scan History",
    "Settings and About",
]
with st.sidebar:
    st.html('<div class="brand"><span class="brandmark">CF</span>CloudFence</div>')
    page = st.radio("Workspace", pages, key="page")
    st.divider()
    st.caption("LOCAL SECURITY CONSOLE")
    st.caption("Static analysis · Read-only inspection")

st.title(page)
try:
    history = api("GET", "/history", params={"limit": 200})
    if page == "Scan Infrastructure":
        scan_page(ROOT)
    elif page == "Settings and About":
        settings()
    elif page == "Scan History":
        history_page(history)
    elif not history:
        st.info("Run a scan to see findings, scores and remediation guidance.")
        st.button("Scan infrastructure", on_click=lambda: st.session_state.update(page="Scan Infrastructure"))
    else:
        options = {row["id"]: row for row in history}
        if st.session_state.get("scan_id") not in options:
            st.session_state.scan_id = next(iter(options))

        def label(scan_id):
            r = options[scan_id]
            return f"{r['created_at'][:19].replace('T', ' ')} UTC   ·   {r['mode']}   ·   {scan_id[:8]}"

        chosen = st.selectbox("Scan", options.keys(), format_func=label, key="scan_id")
        result = api("GET", f"/scan/{chosen}")
        for d in result["diagnostics"][:10]:
            st.warning(f"{d['file']} — {d['message']}")
        if len(result["diagnostics"]) > 10:
            st.caption(f"{len(result['diagnostics'])} diagnostics in the full report.")
        if page == "Security Overview":
            overview(result, history)
        elif page == "Remediation Center":
            details(result, remediation=True)
        else:
            category = {
                "IAM Security": "IAM",
                "Network Security": "Network",
                "Storage Security": "Storage",
                "Secrets Detection": "Secrets",
            }.get(page)
            explorer(result, category)
except RuntimeError as error:
    st.error(str(error))
