# Project Report: Integrated SOC Monitoring & Threat Intelligence Lab

## Objective
Build a safe, reproducible SOC practice environment demonstrating endpoint file integrity monitoring, IDS alert review, SIEM search concepts, IOC extraction, and threat-intelligence enrichment.

## Components
- Python FIM utility using SHA-256 baselines.
- IOC extraction for IPv4 addresses, domains, and common file-hash lengths.
- Optional VirusTotal and AbuseIPDB lookups.
- Streamlit analyst dashboard.
- Wazuh syscheck configuration example.
- Snort alert sample and Splunk ingestion/search examples.

## Workflow
Synthetic security logs are parsed to extract indicators. Optional API integrations enrich the indicators. The FIM utility compares monitored files with a saved baseline and records created, modified, or deleted files. The dashboard presents the generated results for analyst review.

## Validation
Run the quick-start commands in README.md. Confirm that:
1. The IOC script creates `data/ioc_results.json`.
2. The dashboard displays extracted indicators.
3. Editing `lab_data/monitored_files/README.txt` produces a FIM event.
4. Splunk saved searches are visible after importing the supplied configuration into a lab Splunk instance.

## Limitations
This is a learning/portfolio lab, not a production SIEM or endpoint protection platform. The local Python utilities do not replace Wazuh, Snort, or Splunk. API results depend on valid keys, provider access, quotas, and current service behavior.
