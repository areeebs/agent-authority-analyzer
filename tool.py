from __future__ import annotations

import argparse
import fnmatch
import json
import sys
from pathlib import Path
from typing import Any


def matches(scope: str, grants: list[str]) -> bool:
    return any(fnmatch.fnmatchcase(scope, grant) for grant in grants)


def analyze(document: dict[str, Any]) -> dict[str, Any]:
    principals = document.get("principals")
    tools = document.get("tools")
    calls = document.get("calls")
    if not isinstance(principals, dict) or not isinstance(tools, dict) or not isinstance(calls, list):
        raise ValueError("Expected principals and tools objects plus a calls list.")
    findings: list[dict[str, str]] = []
    checked = 0
    for name, record in principals.items():
        scopes = record.get("scopes") if isinstance(record, dict) else None
        if not isinstance(scopes, list) or not all(isinstance(x, str) for x in scopes):
            findings.append({"severity": "error", "code": "invalid_principal_scopes", "subject": str(name)})
        elif "*" in scopes:
            findings.append({"severity": "high", "code": "unbounded_principal", "subject": str(name)})
    for name, record in tools.items():
        if not isinstance(record, dict) or record.get("identity") not in principals:
            findings.append({"severity": "error", "code": "unknown_tool_identity", "subject": str(name)})
            continue
        scopes = record.get("scopes")
        if not isinstance(scopes, list) or not all(isinstance(x, str) for x in scopes):
            findings.append({"severity": "error", "code": "invalid_tool_scopes", "subject": str(name)})
        elif "*" in scopes:
            findings.append({"severity": "high", "code": "unbounded_tool", "subject": str(name)})
    for index, call in enumerate(calls):
        checked += 1
        if not isinstance(call, dict):
            findings.append({"severity": "error", "code": "invalid_call", "subject": str(index)})
            continue
        subject = str(call.get("id", index))
        caller, tool_name = call.get("caller"), call.get("tool")
        if caller not in principals:
            findings.append({"severity": "error", "code": "unknown_caller", "subject": subject})
            continue
        if tool_name not in tools:
            findings.append({"severity": "error", "code": "unknown_tool", "subject": subject})
            continue
        requested = call.get("delegated_scopes", [])
        if not isinstance(requested, list) or not all(isinstance(x, str) for x in requested):
            findings.append({"severity": "error", "code": "invalid_delegation", "subject": subject})
            continue
        caller_scopes = principals[caller].get("scopes", [])
        tool_scopes = tools[tool_name].get("scopes", [])
        if not isinstance(caller_scopes, list) or not isinstance(tool_scopes, list):
            continue
        for scope in requested:
            if not matches(scope, caller_scopes):
                findings.append({"severity": "high", "code": "delegation_exceeds_caller", "subject": subject})
            if not matches(scope, tool_scopes):
                findings.append({"severity": "error", "code": "tool_cannot_supply_scope", "subject": subject})
    return {"calls_checked": checked, "findings": findings, "safe_to_execute": False}


def main() -> int:
    parser = argparse.ArgumentParser(description="Audit declared agent and tool authority; never executes tools.")
    parser.add_argument("policy", type=Path)
    args = parser.parse_args()
    try:
        data = json.loads(args.policy.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("Policy must be a JSON object.")
        report = analyze(data)
        print(json.dumps(report, indent=2))
    except (OSError, json.JSONDecodeError, ValueError) as error:
        print(json.dumps({"error": str(error)}), file=sys.stderr)
        return 2
    return 1 if any(x["severity"] in {"high", "error"} for x in report["findings"]) else 0


if __name__ == "__main__":
    raise SystemExit(main())
