# PR Security Reviewer

A Python portfolio project demonstrating automated IT general controls (ITGC), application security and change-management assurance through deterministic pull request review. It is a standalone prototype, not a production audit or certification tool.

## Architecture

```mermaid
flowchart LR
    A[Normalized PR snapshot] --> B[Deterministic Python rules]
    B --> C[Findings and exit status]
    C --> D[Optional LLM explanation adapter]
    C --> E[Audit evidence JSON]
```

The LLM is advisory only. It receives structured findings, not raw source code or comments, and cannot alter the rule verdict. No API key or paid service is required to run the reviewer.

## Control coverage

| ID | Control objective | Evidence checked |
|---|---|---|
| CM-01 | Change traceability | Recognized ticket reference in PR metadata |
| CM-02 | Segregation of duties | Independent approval of current revision (supplied snapshot) |
| CI-01 | Change approval gates | Required checks present and successful |
| LOG-01 | Accountability | Audit event immediately preceding recognized sensitive operation |
| DATA-01 | Third-party data risk | Literal HTTPS destination matches approved hostname |
| DATA-02 | Data residency | Explicit region matches approved region list |
| SCAN-01 | Review completeness | Python source parses successfully |

These illustrative controls map to common ITGC objectives; they do not establish SOX compliance. Demo allowlists and ticket patterns are defined in `rules.py` and must be replaced with organization-approved policy before real use.

## Quick start

Requires Python 3.10+. From the repository root:

```bash
python -m venv .venv
source .venv/bin/activate  # Git Bash/macOS/Linux
# PowerShell alternative: .venv\Scripts\Activate.ps1
python -m pip install -e .
python -m unittest discover -s tests -v
python -m pr_security_reviewer.evaluate
pr-review examples/sample_pr.json
```

The sample intentionally contains deficiencies. The CLI prints structured JSON and returns exit code 1 when findings exist, or 0 when no configured rules trigger. A nonzero exit is expected for the sample. A finding contains a control ID, evidence and remediation guidance.

## Input contract

The JSON snapshot contains `title`, `body`, `author`, `approved_by` (only valid approvals on the reviewed revision), `checks` (name to result), `required_checks` (branch protection requirements), and `files` (path to full Python source). See `examples/sample_pr.json`. All metadata is supplied locally; it is not fetched or independently authenticated by this project. Do not trust a snapshot supplied by a PR author as proof of approval.

## Optional LLM adapter

`explain.py` accepts a callable that generates text from structured findings. For example, a local stub demonstrates the boundary without external API calls:

```python
from pr_security_reviewer.rules import review
from pr_security_reviewer.explain import explain
import json
from pathlib import Path

findings = review(json.loads(Path('examples/sample_pr.json').read_text()))
print(explain(findings, lambda prompt: 'Advisory explanation only.'))
```

A real model adapter is not included. In a deployment, use an approved model provider, redact evidence as needed, treat generated text as untrusted, and never give the model permission to approve changes, run commands, or modify policy.

## Evaluation and security tests

The repository contains 15 manually labeled synthetic PR snapshots, including missing tickets, self-approval, optional/failed CI checks, unlogged sensitive operations, unapproved hosts/regions, hostname spoofing, and a prompt-injection comment. Evaluation compares the set of expected control IDs with the actual set per snapshot. Precision and recall are micro-averaged across PR/control pairs.

Local evaluation result: 15/15 exact matches; 15 true positives, 0 false positives, 0 false negatives; precision and recall 1.0. These are deliberately small, rule-targeted synthetic cases, not independent validation or production performance. The test suite also checks that a fake model response cannot change findings and that comments do not count as audit logging. No live LLM was tested.

GitHub Actions runs the unit tests and fixture evaluation on push and pull request. It does **not** yet collect or scan real PRs. To make it an actual enforcement gate, implement a trusted GitHub API snapshot collector, read approval freshness and branch rules from GitHub, keep policy outside untrusted PR changes, and configure the workflow as a required check in repository rulesets. Avoid executing untrusted PR code with secrets or elevated permissions.

## Limitations

- Static AST heuristics only; no interprocedural analysis, runtime verification, or comprehensive language support. Recognizes specific direct calls and explicit regions, not every alias, wrapper, assigned/returned sensitive call, or dynamic destination.
- A nearby audit call is not proof that complete, tamper-resistant audit logging occurs. Ticket references do not establish actual ticket approval.
- Full-file scans can flag preexisting issues; no diff-aware filtering. Missing findings do not prove a PR is secure.
- CI status and approval data are synthetic or externally supplied, not independently verified. GitHub branch protection and live model integration are future work.

## Repository layout

- `src/pr_security_reviewer/`: rules, CLI, evaluation and optional explanation interface
- `examples/`: sample snapshot and labeled synthetic test cases
- `tests/`: automated regression tests
- `.github/workflows/tests.yml`: automated test workflow

## Resume description (after reviewing and running the project)

Developed a Python prototype for deterministic PR control checks covering change traceability, independent approvals, CI gate requirements, sensitive-action audit logging, and approved data destinations; implemented an advisory-only LLM adapter interface and evaluated 15 synthetic labeled PR scenarios, including prompt-injection cases.
# pr-security-reviewer
