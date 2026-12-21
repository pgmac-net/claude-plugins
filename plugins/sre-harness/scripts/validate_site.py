#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.11"
# dependencies = ["jsonschema>=4.21", "pyyaml>=6"]
# ///
"""Validate an sre-harness site repository.

Checks site.yaml and the tier definitions against the plugin schemas, then
applies the rules a schema cannot express: referenced paths exist, repo
aliases resolve, audit logs land in a private repository, and no value looks
like a secret.

Exit codes: 0 valid, 1 invalid, 2 no site could be resolved.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import alerts
import autonomy
import catalog_check
import chat_policy
import slo
import stpa
from redact import secret_label
from sre_common import SITE_ENV, SITE_FILE, Report, SiteError, load_yaml, print_findings, resolve_site, schema_errors


def _walk_strings(node: Any, path: str = ""):
    if isinstance(node, dict):
        for key, value in node.items():
            yield from _walk_strings(value, f"{path}/{key}" if path else str(key))
    elif isinstance(node, list):
        for index, value in enumerate(node):
            yield from _walk_strings(value, f"{path}/{index}")
    elif isinstance(node, str):
        yield path, node


def find_secrets(doc: Any) -> list[str]:
    """Flag values that look like secrets. Values are never echoed."""
    found = []
    for path, value in _walk_strings(doc):
        label = secret_label(value)
        if label:
            found.append(f"{path}: looks like a secret ({label}); reference it by environment variable name")
    return found


def check_references(doc: dict[str, Any]) -> list[str]:
    """Repo aliases must resolve, and audit logs must go to a private repo."""
    errors = []
    repos = doc.get("repos", {})
    for section in ("tracker", "audit"):
        alias = doc.get(section, {}).get("repo")
        if alias is not None and alias not in repos:
            errors.append(f"{section}/repo: '{alias}' is not a key of repos")
    catalog = doc.get("catalog", {})
    runbooks_repo = catalog.get("runbooks_repo")
    if runbooks_repo is not None and runbooks_repo not in repos:
        errors.append(f"catalog/runbooks_repo: '{runbooks_repo}' is not a key of repos")
    for name, count in Counter(source["name"] for source in catalog.get("sources", [])).items():
        if count > 1:
            errors.append(f"catalog/sources: source name '{name}' is used {count} times")
    for source in catalog.get("sources", []):
        alias = source["repo"]
        if alias not in repos:
            errors.append(f"catalog/sources/{source['name']}/repo: '{alias}' is not a key of repos")
        elif alias != "catalog" and not repos[alias].get("path"):
            errors.append(f"catalog/sources/{source['name']}/repo: repos/{alias} has no local path to read from")
    audit_alias = doc.get("audit", {}).get("repo")
    if audit_alias in repos and repos[audit_alias].get("visibility") != "private":
        errors.append(
            f"audit/repo: '{audit_alias}' is not private; audit logs record every command "
            "and must not be written to a public repository"
        )
    return errors + _monitoring_problems(doc.get("monitoring", []))


def _monitoring_problems(sources: list[dict[str, Any]]) -> list[str]:
    """Source names are unique, and only a nagios source has a graph proxy (chart.py nagios)."""
    errors = [
        f"monitoring: source name '{name}' is used {count} times"
        for name, count in Counter(source.get("name") for source in sources).items()
        if count > 1
    ]
    errors += [
        f"monitoring/{index}/graph_proxy: only a nagios source has a graph proxy"
        for index, source in enumerate(sources)
        if source.get("graph_proxy") and source.get("type") != "nagios"
    ]
    return errors


def check_paths(site_root: Path, doc: dict[str, Any]) -> tuple[list[str], list[str]]:
    """Paths inside the site repo must exist; missing external checkouts only warn."""
    errors, warnings = [], []
    tiers_file = doc.get("tiers_file")
    if tiers_file and not (site_root / tiers_file).is_file():
        errors.append(f"tiers_file: {tiers_file} does not exist in the site repository")
    catalog_path = doc.get("catalog", {}).get("path")
    if catalog_path and not (site_root / catalog_path).is_dir():
        errors.append(f"catalog/path: {catalog_path} is not a directory in the site repository")
    patterns_path = doc.get("patterns_path")
    if patterns_path and not (site_root / patterns_path).is_dir():
        errors.append(f"patterns_path: {patterns_path} is not a directory in the site repository")

    repos = doc.get("repos", {})
    audit = doc.get("audit", {})
    if audit.get("repo") == "catalog" and audit.get("path"):
        if not (site_root / audit["path"]).is_dir():
            errors.append(f"audit/path: {audit['path']} is not a directory in the site repository")

    for alias, repo in repos.items():
        if alias == "catalog":
            if "path" in repo:
                warnings.append("repos/catalog/path: ignored; the catalog repo is the site root")
            continue
        local = repo.get("path")
        if not local:
            continue
        checkout = Path(local).expanduser()
        if not checkout.is_dir():
            warnings.append(f"repos/{alias}/path: local checkout not found: {local}")
            continue
        for key in ("runbooks_path", "pirs_path", "templates_path"):
            if repo.get(key) and not (checkout / repo[key]).exists():
                warnings.append(f"repos/{alias}/{key}: {repo[key]} not found in {local}")
    return errors, warnings


def _assist_problems(site_root: Path, assist: dict[str, Any]) -> list[str]:
    """What is wrong with the advisory helper's settings."""
    problems = []
    if assist.get("enabled") and not assist.get("api_key_env"):
        problems.append("incident/assist: enabled but no api_key_env names where the key is held")
    if assist.get("mask_file") and not (site_root / assist["mask_file"]).is_file():
        problems.append(f"incident/assist/mask_file: {assist['mask_file']} does not exist in the site repository")
    return problems


def check_incident(site_root: Path, doc: dict[str, Any]) -> tuple[list[str], dict[str, Any]]:
    """The incident section must name a real time zone, existing procedures and a private drill tracker."""
    errors = []
    incident = doc.get("incident", {})
    repos = doc.get("repos", {})
    try:
        ZoneInfo(incident.get("timezone", ""))
    except (ZoneInfoNotFoundError, ValueError):
        errors.append("incident/timezone: not a known IANA time zone")

    procedures_dir = site_root / incident.get("procedures_path", "")
    if not procedures_dir.is_dir():
        errors.append(
            f"incident/procedures_path: {incident.get('procedures_path')} is not a directory in the site repository"
        )
    else:
        for stage, files in incident.get("procedures", {}).items():
            for name in files:
                if not (procedures_dir / name).is_file():
                    errors.append(f"incident/procedures/{stage}: {name} not found in {incident['procedures_path']}")

    criteria = incident.get("severity_criteria")
    if criteria and criteria["repo"] not in repos:
        errors.append(f"incident/severity_criteria/repo: '{criteria['repo']}' is not a key of repos")
    drill = incident.get("drill")
    if drill:
        if drill["repo"] not in repos:
            errors.append(f"incident/drill/repo: '{drill['repo']}' is not a key of repos")
        elif repos[drill["repo"]].get("visibility") != "private":
            errors.append(
                f"incident/drill/repo: '{drill['repo']}' is not private; practice incidents must not be published"
            )
    autonomy_file = incident.get("autonomy_file")
    if autonomy_file and not (site_root / autonomy_file).is_file():
        errors.append(f"incident/autonomy_file: {autonomy_file} does not exist in the site repository")
    assist = incident.get("assist")
    errors.extend(_assist_problems(site_root, assist or {}))

    summary = {
        "timezone": incident.get("timezone"),
        "update_minutes": incident.get("update_minutes", {}),
        "procedures": {stage: len(files) for stage, files in incident.get("procedures", {}).items()},
        "drill": f"{drill['repo']} ({drill['label']})" if drill else None,
        "assist": assist["provider"] if assist and assist["enabled"] else None,
    }
    return errors, summary


def _action_problems(action: dict[str, Any], known: set[str]) -> list[str]:
    """What is wrong with one pre-approved action."""
    problems = []
    if action["service"] not in known:
        problems.append(f"service {action['service']} is not in the catalog")
    if not autonomy.SAFE_TEMPLATE.fullmatch(action["command"]):
        problems.append(
            "command may contain only letters, digits, . _ : / = @ , + - {placeholders} and single spaces; "
            "no quoting, shell operators or anything a shell would expand"
        )
    used = set(autonomy.PLACEHOLDER.findall(action["command"]))
    rules = action.get("parameters", {})
    problems += [f"placeholder {{{name}}} has no rule under parameters" for name in sorted(used - set(rules))]
    problems += [f"parameter '{name}' is not used in the command" for name in sorted(set(rules) - used)]
    for name, rule in rules.items():
        try:
            re.compile(rule.get("pattern", ""))
        except re.error:
            problems.append(f"parameter '{name}' has a pattern that is not a valid regular expression")
    return problems


def check_autonomy(site_root: Path, doc: dict[str, Any]) -> tuple[list[str], dict[str, Any]]:
    """The allow-list of pre-approved actions must be well-formed and refer to real services."""
    name = doc.get("incident", {}).get("autonomy_file")
    if not name or not (site_root / name).is_file():
        return [], {}
    allow = load_yaml(site_root / name)
    errors = [f"{name}: {msg}" for msg in schema_errors(allow, "autonomy.schema.json")]
    if errors:
        return errors, {}

    known = set()
    catalog_dir = site_root / doc["catalog"]["path"]
    if catalog_dir.is_dir():
        known = {entity.ref for entity in catalog_check.load_entities(catalog_dir, catalog_check.CatalogReport())}
    for ref in allow.get("disabled_services", []):
        if ref not in known:
            errors.append(f"{name}: disabled_services names {ref}, which is not in the catalog")
    for action_id, count in Counter(action["id"] for action in allow["actions"]).items():
        if count > 1:
            errors.append(f"{name}: action id '{action_id}' is used {count} times")
    for action in allow["actions"]:
        errors.extend(f"{name}: action '{action['id']}': {msg}" for msg in _action_problems(action, known))
    enabled = [a["id"] for a in allow["actions"] if a.get("enabled", True)]
    return errors, {
        "tier2_enabled": allow["tier2_enabled"],
        "actions": len(allow["actions"]),
        "enabled_actions": len(enabled),
    }


# Identifier shapes per chat platform: (channel, user).
CHAT_IDS = {"slack": (re.compile(r"^[CG][A-Z0-9]{8,12}$"), re.compile(r"^[UW][A-Z0-9]{8,12}$"))}


def check_chat(doc: dict[str, Any]) -> tuple[list[str], list[str], dict[str, Any] | None]:
    """The chat gateway's identities must have the platform's shape; approvers must be responders."""
    chat = doc.get("chat") or {}
    if not chat:
        return [], [], None
    errors = []
    channel_id, user_id = CHAT_IDS[chat["adapter"]]
    if not channel_id.fullmatch(chat["hub_channel"]):
        errors.append(f"chat/hub_channel: not a {chat['adapter']} channel ID")
    for key in ("responders", "approvers"):
        errors += [
            f"chat/{key}/{index}: not a {chat['adapter']} user ID"
            for index, value in enumerate(chat[key])
            if not user_id.fullmatch(value)
        ]
    outsiders = [index for index, value in enumerate(chat["approvers"]) if value not in chat["responders"]]
    errors += [f"chat/approvers/{index}: not listed in chat/responders" for index in outsiders]
    if len(set(chat["secrets_env"].values())) < len(chat["secrets_env"]):
        errors.append("chat/secrets_env: each token needs its own environment variable")
    sizes = chat.get("attachments") or {}
    max_file = sizes.get("max_file_kb", 64)
    if sizes.get("head_kb", 8) > max_file:
        errors.append("chat/attachments/head_kb: larger than max_file_kb")
    if sizes.get("max_message_kb", 128) < max_file:
        errors.append("chat/attachments/max_message_kb: smaller than max_file_kb")
    rule_errors, rule_warnings = chat_policy.site_findings(chat)
    errors += rule_errors
    return (
        errors,
        rule_warnings,
        {
            "adapter": chat["adapter"],
            "responders": len(chat["responders"]),
            "approvers": len(chat["approvers"]),
            "site_allow_rules": len(chat.get("allow", [])),
            "auto_approve_reads": chat.get("auto_approve_reads", True) is not False,
        },
    )


def check_runner(doc: dict[str, Any]) -> tuple[list[str], dict[str, Any] | None]:
    """Unattended triage needs the gateway, a nagios source, and a private place for records nobody has read."""
    runner = doc.get("runner") or {}
    if not runner:
        return [], None
    errors = []
    if not doc.get("chat"):
        errors.append("runner: needs a chat section; the chat gateway runs the triage")
    sources = {entry["name"]: entry for entry in doc.get("monitoring", [])}
    source = sources.get(runner["source"])
    if source is None:
        errors.append(f"runner/source: '{runner['source']}' is not a monitoring source name")
    elif source["type"] != "nagios":
        errors.append(f"runner/source: '{runner['source']}' is {source['type']}; only nagios is supported")
    elif not runner.get("status_url") and not source.get("endpoint"):
        errors.append("runner/status_url: needed, as the monitoring source has no endpoint")
    repos = doc.get("repos", {})
    alias = runner["tracker_repo"]
    if alias not in repos:
        errors.append(f"runner/tracker_repo: '{alias}' is not a key of repos")
    elif repos[alias].get("visibility") != "private":
        errors.append(
            f"runner/tracker_repo: '{alias}' is not private; unattended triage writes what no person has read yet"
        )
    if bool(runner.get("user_env")) != bool(runner.get("password_env")):
        errors.append("runner: user_env and password_env go together")
    elif runner.get("user_env"):
        url = runner.get("status_url") or (
            source["endpoint"].rstrip("/") + "/cgi-bin/statusjson.cgi" if source and source.get("endpoint") else ""
        )
        if url and (problem := alerts.cleartext_login_problem(url, alerts.allow_http_hosts(doc))):
            errors.append(f"runner/status_url: {problem}")
    return errors, {
        "enabled": runner["enabled"],
        "source": runner["source"],
        "tiers": runner.get("tiers", [1]),
        "tracker_repo": alias,
    }


def check_security_triage(doc: dict[str, Any]) -> tuple[list[str], dict[str, Any] | None]:
    """Security triage needs the gateway, and the runner's private place for an urgent finding's incident."""
    section = doc.get("security_triage") or {}
    if not section:
        return [], None
    errors = []
    if not doc.get("chat"):
        errors.append("security_triage: needs a chat section; the chat gateway runs the triage")
    if not (doc.get("runner") or {}).get("tracker_repo"):
        errors.append("security_triage: needs runner.tracker_repo, where an urgent finding's private incident opens")
    return errors, {"enabled": section["enabled"], "owner": section["owner"]}


def check_slo(
    site_root: Path, doc: dict[str, Any], tiers_doc: dict[str, Any] | None
) -> tuple[list[str], list[str], dict[str, Any] | None]:
    """Journeys and SLOs must be valid; services whose tier requires journeys are warned about until they have one."""
    if not doc.get("slo"):
        return [], [], None
    catalog_dir = site_root / doc["catalog"]["path"]
    entities = catalog_check.load_entities(catalog_dir, catalog_check.CatalogReport()) if catalog_dir.is_dir() else []
    found = slo.load(site_root, doc, {entity.ref for entity in entities})
    services = {e.ref: e.spec["sre"]["tier"] for e in entities if e.doc["kind"] == "Component" and "sre" in e.spec}
    tiers = {tier["id"]: tier for tier in (tiers_doc or {}).get("tiers", [])}
    coverage_warnings, summary = slo.coverage(found, services, tiers)
    return found.errors, [*found.warnings, *coverage_warnings], summary


def check_tiers(site_root: Path, doc: dict[str, Any]) -> tuple[list[str], dict[str, Any], dict[str, Any] | None]:
    """Validate the tier definitions file named by site.yaml. Returns errors, summary and the document."""
    tiers_file = doc.get("tiers_file")
    if not tiers_file or not (site_root / tiers_file).is_file():
        return [], {}, None
    tiers_doc = load_yaml(site_root / tiers_file)
    errors = [f"{tiers_file}: {msg}" for msg in schema_errors(tiers_doc, "tiers.schema.json")]
    if errors:
        return errors, {}, None
    tiers = tiers_doc["tiers"]
    for key in ("id", "name"):
        for value, count in Counter(tier[key] for tier in tiers).items():
            if count > 1:
                errors.append(f"{tiers_file}: tier {key} '{value}' is used {count} times")
    return errors, {"tiers": [f"{tier['id']}:{tier['name']}" for tier in tiers]}, tiers_doc


def check_stpa(site_root: Path, doc: dict[str, Any], report: Report) -> list[str]:
    """Check every STPA analysis; add its problems to the report and return one line per analysis."""
    analyses = stpa.load_analyses(site_root, doc, stpa.catalog_services(site_root, doc))
    report.errors.extend(f"{a.rel}: {msg}" for a in analyses for msg in a.errors)
    report.warnings.extend(f"{a.rel}: {msg}" for a in analyses for msg in a.warnings)
    return [f"{a.path.stem} ({a.meta.get('status', '?')})" for a in analyses]


def validate(site_root: Path) -> Report:
    """Run every check against one site repository."""
    report = Report(site_root=site_root)
    doc = load_yaml(site_root / SITE_FILE)
    report.errors.extend(f"{SITE_FILE}: {msg}" for msg in schema_errors(doc, "site.schema.json"))
    if not isinstance(doc, dict):
        return report

    report.errors.extend(f"{SITE_FILE}: {msg}" for msg in find_secrets(doc))
    if report.errors:
        # Later checks assume a schema-valid document.
        return report

    report.errors.extend(f"{SITE_FILE}: {msg}" for msg in check_references(doc))
    path_errors, path_warnings = check_paths(site_root, doc)
    report.errors.extend(f"{SITE_FILE}: {msg}" for msg in path_errors)
    report.warnings.extend(f"{SITE_FILE}: {msg}" for msg in path_warnings)
    tier_errors, tier_summary, tiers_doc = check_tiers(site_root, doc)
    report.errors.extend(tier_errors)
    incident_errors, incident_summary = check_incident(site_root, doc)
    report.errors.extend(f"{SITE_FILE}: {msg}" for msg in incident_errors)
    autonomy_errors, autonomy_summary = ([], {}) if path_errors else check_autonomy(site_root, doc)
    report.errors.extend(autonomy_errors)
    incident_summary["autonomy"] = autonomy_summary or None
    chat_errors, chat_warnings, chat_summary = check_chat(doc)
    report.errors.extend(f"{SITE_FILE}: {msg}" for msg in chat_errors)
    report.warnings.extend(f"{SITE_FILE}: {msg}" for msg in chat_warnings)
    report.errors.extend(f"{SITE_FILE}: {msg}" for msg in check_runner(doc)[0] + check_security_triage(doc)[0])

    catalog_summary: dict[str, Any] = {}
    if not path_errors and not tier_errors:
        catalog_report = catalog_check.check(site_root, doc, tiers_doc)
        report.errors.extend(f"catalog: {msg}" for msg in catalog_report.errors)
        report.warnings.extend(f"catalog: {msg}" for msg in catalog_report.warnings)
        catalog_summary = catalog_report.summary
    slo_errors, slo_warnings, slo_summary = ([], [], None) if path_errors else check_slo(site_root, doc, tiers_doc)
    report.errors.extend(slo_errors)
    report.warnings.extend(slo_warnings)
    report.summary = {
        "site": doc["site"]["name"],
        "repos": {alias: repo["visibility"] for alias, repo in doc["repos"].items()},
        "monitoring": [f"{src['name']} ({src['type']})" for src in doc["monitoring"]],
        "catalog_sources": [f"{src['name']} ({src['type']})" for src in doc["catalog"].get("sources", [])],
        "catalog": catalog_summary,
        "audit": f"{doc['audit']['repo']}:{doc['audit']['path']}",
        "incident": incident_summary,
        "chat_configured": bool(doc.get("chat")),
        "chat": chat_summary,
        "runner": check_runner(doc)[1],
        "security_triage": check_security_triage(doc)[1],
        "slo_configured": bool(doc.get("slo")),
        "slo": slo_summary,
        "stpa_analyses": [] if path_errors else check_stpa(site_root, doc, report),
        **tier_summary,
    }
    return report


def _print_report(report: Report) -> None:
    print(f"site: {report.site_root}")
    print_findings(report.summary, report.warnings, report.errors)
    print("valid" if report.ok else f"invalid: {len(report.errors)} error(s)")


def main(argv: list[str] | None = None) -> int:
    """Command-line entry point."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--site", help=f"site repository path (default: {SITE_ENV}, then ~/.config/sre-harness/site)")
    parser.add_argument("--json", action="store_true", help="print the report as JSON")
    args = parser.parse_args(argv)

    try:
        site_root = resolve_site(args.site)
        report = validate(site_root)
    except SiteError as exc:
        if args.json:
            print(json.dumps({"ok": False, "errors": [str(exc)]}))
        else:
            print(f"ERROR {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(report.as_dict(), indent=2))
    else:
        _print_report(report)
    return 0 if report.ok else 1


if __name__ == "__main__":
    sys.exit(main())
