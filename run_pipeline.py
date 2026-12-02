from pathlib import Path
import subprocess, sys
from common import ROOT

def run(script, *args):
    cmd = [sys.executable, str(ROOT / "src" / script), *args]
    print("\n>>>", " ".join(cmd))
    subprocess.run(cmd, check=True, cwd=ROOT)

if __name__ == "__main__":
    run("fim_monitor.py", "--path", str(ROOT / "lab_data/monitored_files"))
    run("ioc_enricher.py", "--input", str(ROOT / "lab_data/sample_security.log"),
        "--output", str(ROOT / "data/ioc_results.json"))
    print("\nPipeline complete. Start dashboard with: streamlit run dashboard/app.py")
