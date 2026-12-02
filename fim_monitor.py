import argparse, hashlib, json
from pathlib import Path
from common import ROOT, DATA, utc_now, append_jsonl

BASELINE = DATA / "fim_baseline.json"
EVENTS = DATA / "fim_events.jsonl"

def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

def snapshot(folder):
    result = {}
    for p in Path(folder).rglob("*"):
        if p.is_file():
            result[str(p.resolve())] = digest(p)
    return result

def main():
    parser = argparse.ArgumentParser(description="Simple SHA-256 file integrity monitor.")
    parser.add_argument("--path", default=str(ROOT / "lab_data/monitored_files"))
    parser.add_argument("--reset", action="store_true", help="Create a new baseline (overwrites old baseline).")
    args = parser.parse_args()
    current = snapshot(args.path)
    if args.reset or not BASELINE.exists():
        BASELINE.write_text(json.dumps(current, indent=2), encoding="utf-8")
        print(f"Baseline created for {len(current)} files: {BASELINE}")
        return
    previous = json.loads(BASELINE.read_text(encoding="utf-8"))
    for name in sorted(set(previous) | set(current)):
        if name not in previous:
            status = "created"
        elif name not in current:
            status = "deleted"
        elif previous[name] != current[name]:
            status = "modified"
        else:
            continue
        event = {"timestamp": utc_now(), "event_type": "fim",
                 "status": status, "file": name,
                 "old_sha256": previous.get(name), "new_sha256": current.get(name),
                 "severity": "medium" if status == "modified" else "low"}
        append_jsonl(EVENTS, event)
        print(json.dumps(event))
    BASELINE.write_text(json.dumps(current, indent=2), encoding="utf-8")

if __name__ == "__main__":
    main()
