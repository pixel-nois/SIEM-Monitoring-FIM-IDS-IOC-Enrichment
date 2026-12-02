import json, sys
from pathlib import Path
import pandas as pd
import streamlit as st

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from common import DATA, read_jsonl

st.set_page_config(page_title="Integrated SOC Home Lab", page_icon="🛡️", layout="wide")
st.title("🛡️ Integrated SOC Monitoring Dashboard")
st.caption("Synthetic lab telemetry • FIM • IOC enrichment • alert triage")

log_path = ROOT / "lab_data/sample_security.log"
logs = log_path.read_text(encoding="utf-8").splitlines() if log_path.exists() else []
fim = read_jsonl(DATA / "fim_events.jsonl")
ioc_path = DATA / "ioc_results.json"
ioc = json.loads(ioc_path.read_text()) if ioc_path.exists() else {"results": []}

c1, c2, c3 = st.columns(3)
c1.metric("Sample log lines", len(logs))
c2.metric("FIM events", len(fim))
c3.metric("Extracted IOCs", len(ioc.get("results", [])))

st.subheader("IOC investigation")
if ioc.get("results"):
    df = pd.json_normalize(ioc["results"])
    st.dataframe(df, use_container_width=True)
else:
    st.info("No IOC results yet. Run: python src/ioc_enricher.py")

st.subheader("File Integrity Monitoring")
if fim:
    st.dataframe(pd.DataFrame(fim).sort_values("timestamp", ascending=False),
                 use_container_width=True)
else:
    st.info("No FIM changes recorded. Run the FIM monitor, then modify a monitored lab file.")

st.subheader("Sample security events")
st.code("\n".join(logs[:100]) if logs else "No sample log found.", language="text")

st.subheader("Analyst triage checklist")
st.markdown("""
1. Validate the alert source and timestamp.
2. Identify the affected host, user, file, IP, or domain.
3. Check whether the indicator is expected in this lab.
4. Review threat-intelligence results; treat reputation as context, not proof.
5. Record evidence, impact, confidence, and recommended next steps.
6. Escalate suspected real incidents according to the organization's process.
""")
