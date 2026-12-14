"""domainbind - credential domain binding enforcement auditor.

Zero dependency. Distinct detector; shared evidence-first report core.
Every finding carries source, line, rule id and a truncated raw evidence line.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from ._core import (SEVERITIES, SEV_ORDER, Finding, Report, Rule, build_report,
                    make, passes, render_json, render_text)

RULES: tuple[Rule, ...] = (
    Rule("DB001", 'approved domain not enforced', "critical", 'domain is recorded as approved but enforcement flag is false'),
    Rule("DB002", 'key sent to unapproved domain', "critical", 'a credential was transmitted to a domain outside the approved set'),
    Rule("DB003", 'domain suffix confusion', "medium", 'target contains an approved domain as a non-suffix substring'),
    Rule("DB004", 'key sent with no domain', "high", 'credential transmission record has no destination domain'),
)
RULE_BY_ID = {r.id: r for r in RULES}


def _norm(domain: str) -> str:
    value = str(domain).strip().lower()
    if "://" in value:
        value = value.split("://", 1)[1]
    return value.split("/")[0].split(":")[0].rstrip(".")


def audit_text(text: str, source: str = "binding.json") -> Report:
    findings = []
    try:
        data = json.loads(text)
    except (ValueError, TypeError):
        report = build_report([])
        report.errors.append("input is not valid JSON")
        return report
    declared = data.get("approved_domains", [])
    egress = data.get("egress", [])
    if not isinstance(declared, list) or not isinstance(egress, list):
        report = build_report([])
        report.errors.append("approved_domains and egress must be JSON arrays")
        return report
    approved = {_norm(d) for d in declared if str(d).strip()}
    scanned = 0
    for idx, event in enumerate(egress, 1):
        if not isinstance(event, dict):
            continue
        scanned += 1
        domain = _norm(event.get("domain", ""))
        key_sent = bool(event.get("key_sent"))
        is_approved = bool(event.get("approved"))
        enforced = bool(event.get("enforced"))
        if is_approved and not enforced:
            findings.append(make(RULE_BY_ID, source, idx, "DB001",
                                 f"domain={domain} approved=true enforced=false"))
        if key_sent and not domain:
            findings.append(make(RULE_BY_ID, source, idx, "DB004", "key_sent=true domain=''"))
        elif key_sent and domain and domain not in approved:
            findings.append(make(RULE_BY_ID, source, idx, "DB002",
                                 f"domain={domain} approved={sorted(approved)}"))
        if domain:
            for name in sorted(approved):
                if name and name in domain and domain != name and not domain.endswith("." + name):
                    findings.append(make(RULE_BY_ID, source, idx, "DB003",
                                         f"domain={domain} contains={name}"))
                    break
    return build_report(findings, scanned=scanned)


def audit_file(path, *extra):
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
    except OSError as exc:
        report = Report()
        report.errors.append(str(exc))
        return report
    return audit_text(text, path.replace("\\", "/").split("/")[-1], *extra)
