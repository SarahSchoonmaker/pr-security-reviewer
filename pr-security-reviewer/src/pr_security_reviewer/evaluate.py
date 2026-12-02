"""Evaluate a small, hand-labeled synthetic fixture set (finding categories)."""
import json
from pathlib import Path
from .rules import review

def evaluate(cases):
    tp = fp = fn = exact = 0
    for case in cases:
        actual = {f.control for f in review(case["pr"])}
        expected = set(case["expected"])
        tp += len(actual & expected)
        fp += len(actual - expected)
        fn += len(expected - actual)
        exact += actual == expected
    return {"cases": len(cases), "exact_matches": exact, "tp": tp, "fp": fp, "fn": fn,
            "precision": tp / (tp + fp) if tp + fp else None,
            "recall": tp / (tp + fn) if tp + fn else None}

if __name__ == "__main__":
    cases = json.loads(Path("examples/labeled_prs.json").read_text())
    result = evaluate(cases)
    print(json.dumps(result, indent=2))
    raise SystemExit(int(result["exact_matches"] != result["cases"]))
