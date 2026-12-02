import argparse, hashlib, ipaddress, json, os, re
from pathlib import Path
import requests
from dotenv import load_dotenv
from common import ROOT, DATA, utc_now

IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
DOMAIN_RE = re.compile(r"\b(?:[a-zA-Z0-9-]+\.)+(?:example|com|net|org|io|test)\b", re.I)
HASH_RE = re.compile(r"\b(?:[A-Fa-f0-9]{32}|[A-Fa-f0-9]{40}|[A-Fa-f0-9]{64})\b")

def extract_iocs(text):
    found = {"ip": set(), "domain": set(), "hash": set()}
    for value in IP_RE.findall(text):
        try:
            ip = ipaddress.ip_address(value)
            if not ip.is_loopback and not ip.is_multicast:
                found["ip"].add(value)
        except ValueError:
            pass
    found["domain"].update(DOMAIN_RE.findall(text))
    found["hash"].update(HASH_RE.findall(text))
    return {k: sorted(v) for k, v in found.items()}

def vt_lookup(value, kind, api_key):
    if not api_key:
        return {"provider": "VirusTotal", "status": "not_configured"}
    headers = {"x-apikey": api_key}
    if kind == "ip":
        url = f"https://www.virustotal.com/api/v3/ip_addresses/{value}"
    elif kind == "domain":
        url = f"https://www.virustotal.com/api/v3/domains/{value}"
    else:
        url = f"https://www.virustotal.com/api/v3/files/{value}"
    try:
        r = requests.get(url, headers=headers, timeout=15)
        if r.status_code == 200:
            attrs = r.json().get("data", {}).get("attributes", {})
            stats = attrs.get("last_analysis_stats", {})
            return {"provider": "VirusTotal", "status": "ok", "stats": stats}
        return {"provider": "VirusTotal", "status": f"http_{r.status_code}"}
    except requests.RequestException as exc:
        return {"provider": "VirusTotal", "status": "request_error", "detail": str(exc)}

def abuseipdb_lookup(value, api_key):
    if not api_key:
        return {"provider": "AbuseIPDB", "status": "not_configured"}
    try:
        r = requests.get(
            "https://api.abuseipdb.com/api/v2/check",
            headers={"Key": api_key, "Accept": "application/json"},
            params={"ipAddress": value, "maxAgeInDays": "90"},
            timeout=15,
        )
        if r.status_code == 200:
            d = r.json().get("data", {})
            return {"provider": "AbuseIPDB", "status": "ok",
                    "abuseConfidenceScore": d.get("abuseConfidenceScore"),
                    "totalReports": d.get("totalReports")}
        return {"provider": "AbuseIPDB", "status": f"http_{r.status_code}"}
    except requests.RequestException as exc:
        return {"provider": "AbuseIPDB", "status": "request_error", "detail": str(exc)}

def enrich_file(input_path, output_path):
    load_dotenv(ROOT / ".env")
    text = Path(input_path).read_text(encoding="utf-8", errors="replace")
    iocs = extract_iocs(text)
    vt_key = os.getenv("VIRUSTOTAL_API_KEY", "")
    abuse_key = os.getenv("ABUSEIPDB_API_KEY", "")
    results = []
    for kind, values in iocs.items():
        for value in values:
            item = {"type": kind, "indicator": value, "timestamp": utc_now(),
                    "virustotal": vt_lookup(value, kind, vt_key)}
            if kind == "ip":
                item["abuseipdb"] = abuseipdb_lookup(value, abuse_key)
            results.append(item)
    output = {"generated_at": utc_now(), "source": str(input_path),
              "count": len(results), "results": results}
    Path(output_path).parent.mkdir(parents=True, exist_ok=True)
    Path(output_path).write_text(json.dumps(output, indent=2), encoding="utf-8")
    print(json.dumps(output, indent=2))

if __name__ == "__main__":
    p = argparse.ArgumentParser(description="Extract and optionally enrich IOCs from a log file.")
    p.add_argument("--input", default=str(ROOT / "lab_data/sample_security.log"))
    p.add_argument("--output", default=str(DATA / "ioc_results.json"))
    a = p.parse_args()
    enrich_file(a.input, a.output)
