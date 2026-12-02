"""Pure, deterministic checks over a normalized PR snapshot."""
import ast
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

@dataclass(frozen=True)
class Finding:
    control: str
    evidence: str
    remediation: str

SENSITIVE = {"process_payment", "grant_permission", "export_customer_data"}
HOSTS = {"api.approved.example"}
REGIONS = {"us-east-1", "us-west-2"}
REQUIRED_CHECKS = {"security-scan", "unit-tests"}
TICKET = re.compile(r"\b(?:SEC|IT|RISK)-[1-9]\d*\b")

def call_name(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return ""

def literal(node):
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None

def review(pr):
    findings = []
    def flag(control, evidence, remediation):
        findings.append(Finding(control, evidence, remediation))
    if not TICKET.search(pr.get("title", "") + " " + pr.get("body", "")):
        flag("CM-01", "No recognized ticket reference", "Link an approved change ticket.")
    if not set(pr.get("approved_by", [])) - {pr.get("author")}:
        flag("CM-02", "No independent approval of current revision", "Obtain independent approval.")
    for check in sorted(REQUIRED_CHECKS):
        if pr.get("checks", {}).get(check) != "success" or check not in pr.get("required_checks", []):
            flag("CI-01", f"{check}: not required and successful", "Require a successful check in branch protection.")
    for path, source in sorted(pr.get("files", {}).items()):
        if not path.endswith(".py"):
            continue
        try:
            tree = ast.parse(source)
        except SyntaxError:
            flag("SCAN-01", f"{path}: invalid Python", "Resolve parse error and rerun review.")
            continue
        # Heuristic: require an audit_event call immediately before a sensitive
        # action in the same statement block. Not proof of runtime logging.
        for parent in ast.walk(tree):
            for _, value in ast.iter_fields(parent):
                if not isinstance(value, list) or not all(isinstance(x, ast.stmt) for x in value):
                    continue
                for i, stmt in enumerate(value):
                    if not isinstance(stmt, ast.Expr) or not isinstance(stmt.value, ast.Call):
                        continue
                    if call_name(stmt.value.func) in SENSITIVE:
                        prev = value[i-1] if i else None
                        logged = isinstance(prev, ast.Expr) and isinstance(prev.value, ast.Call) and call_name(prev.value.func) == "audit_event"
                        if not logged:
                            flag("LOG-01", f"{path}:{stmt.lineno}: {call_name(stmt.value.func)}", "Add an appropriate audit event for the sensitive action.")
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            name = call_name(node.func)
            if name in {"get", "post", "put", "delete", "request"} and isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name) and node.func.value.id == "requests":
                arg = node.args[1 if name == "request" else 0] if len(node.args) > (1 if name == "request" else 0) else next((kw.value for kw in node.keywords if kw.arg == "url"), None)
                url = literal(arg)
                try:
                    parsed = urlsplit(url) if url else None
                    allowed = parsed and parsed.scheme == "https" and parsed.hostname in HOSTS and not parsed.username and not parsed.password
                except ValueError:
                    allowed = False
                if not allowed:
                    flag("DATA-01", f"{path}:{node.lineno}: destination not statically approved", "Use an approved HTTPS destination or obtain manual review.")
            for kw in node.keywords:
                if kw.arg == "region_name" and literal(kw.value) not in REGIONS:
                    flag("DATA-02", f"{path}:{node.lineno}: region not statically approved", "Use an approved region or obtain manual review.")
    return findings
