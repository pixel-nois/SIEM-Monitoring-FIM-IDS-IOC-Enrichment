import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from ioc_enricher import extract_iocs

def test_extracts_documentation_ip_domain_and_hash():
    sample = "src_ip=198.51.100.23 domain=malware-simulation.example sha256=" + "a"*64
    result = extract_iocs(sample)
    assert "198.51.100.23" in result["ip"]
    assert "malware-simulation.example" in result["domain"]
    assert "a"*64 in result["hash"]
