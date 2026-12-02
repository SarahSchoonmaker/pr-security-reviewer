import argparse
import json
from dataclasses import asdict
from pathlib import Path
from .rules import review

def main():
    parser = argparse.ArgumentParser(description="Review a normalized PR snapshot")
    parser.add_argument("snapshot", type=Path)
    args = parser.parse_args()
    pr = json.loads(args.snapshot.read_text(encoding="utf-8"))
    findings = review(pr)
    print(json.dumps({"status": "review_required" if findings else "no_findings", "findings": [asdict(f) for f in findings]}, indent=2))
    return int(bool(findings))

if __name__ == "__main__":
    raise SystemExit(main())
