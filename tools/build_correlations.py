#!/usr/bin/env python3
"""Generates the correlation rules of the Threat Brief pack (Packs/ThreatBrief/CorrelationRules).

Every rule joins tenant telemetry with the latest state of a Threat Brief dataset. Rules ship disabled-by-default
behaviour is up to the tenant (correlation rules from a content pack are installed and can be disabled); the
descriptions state that Threat Brief data is experimental CTI and must be reviewed before automatic response.
"""
from __future__ import annotations

import json
import sys
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from xql_arrays import inline  # noqa: E402
NS = uuid.UUID("6f1c3a52-6a8e-4d5b-9b65-3c8d2f0e7a11")

IOCS = ('dataset = threatbrief_iocs_raw | dedup story_id by desc ingested_at '
        '| filter ioc_status = "active" and action in ("block", "hunt")')

RULES = [
    {
        "name": "Threat Brief - Endpoint connection to a Threat Brief IP",
        "description": "An endpoint opened a network connection to an IP address listed as active by Threat Brief "
                       "(action block or hunt). Review the Threat Brief article before any automatic response.",
        "category": "INFILTRATION",
        "severity": "SEV_040_HIGH",
        "window": "15 minutes", "cron": "*/15 * * * *",
        "query": ('dataset = xdr_data | filter event_type = ENUM.NETWORK and action_remote_ip != null '
                  '| fields _time, agent_id, agent_hostname, action_remote_ip, action_remote_port, actor_process_image_name, '
                  'actor_process_image_path, actor_process_image_sha256, actor_process_command_line, actor_effective_username '
                  f'| join type = inner ({IOCS} and ip != null | fields ip, action, confidence, campaigns, tb_ioc_score, primary_source, tb_url) '
                  'as tb tb.ip = action_remote_ip '
                  '| comp count() as connections, min(_time) as first_time, max(_time) as last_time by agent_id, agent_hostname, '
                  'action_remote_ip, actor_process_image_name, actor_process_image_path, actor_process_image_sha256, '
                  'actor_effective_username, action, tb_ioc_score, primary_source, tb_url'),
        "fields": {"agent_hostname": "agent_hostname", "agent_id": "agent_id", "action_remote_ip": "action_remote_ip",
                   "actor_process_image_name": "actor_process_image_name", "actor_process_image_path": "actor_process_image_path",
                   "actor_process_image_sha256": "actor_process_image_sha256", "actor_effective_username": "actor_effective_username"},
        "mitre": {"TA0011 - Command and Control": ["T1071 - Application Layer Protocol"]},
    },
    {
        "name": "Threat Brief - DNS query for a Threat Brief domain",
        "description": "An endpoint resolved a domain listed as active by Threat Brief (action block or hunt). Review the "
                       "Threat Brief article before any automatic response.",
        "category": "INFILTRATION",
        "severity": "SEV_040_HIGH",
        "window": "15 minutes", "cron": "*/15 * * * *",
        "query": ('dataset = xdr_data | filter dns_query_name != null | alter qname = lowercase(dns_query_name) '
                  '| fields _time, agent_id, agent_hostname, qname, actor_process_image_name, actor_process_image_path, '
                  'actor_effective_username '
                  f'| join type = inner ({IOCS} and domain != null | fields domain, action, confidence, campaigns, tb_ioc_score, primary_source, tb_url) '
                  'as tb tb.domain = qname '
                  '| comp count() as queries, min(_time) as first_time, max(_time) as last_time by agent_id, agent_hostname, qname, '
                  'actor_process_image_name, actor_process_image_path, actor_effective_username, action, tb_ioc_score, primary_source, tb_url'),
        "fields": {"agent_hostname": "agent_hostname", "agent_id": "agent_id", "dns_query_name": "qname",
                   "actor_process_image_name": "actor_process_image_name", "actor_process_image_path": "actor_process_image_path",
                   "actor_effective_username": "actor_effective_username"},
        "mitre": {"TA0011 - Command and Control": ["T1071.004 - Application Layer Protocol: DNS"]},
    },
    {
        "name": "Threat Brief - Process with a Threat Brief file hash",
        "description": "A process whose SHA-256 is listed as active by Threat Brief started on an endpoint.",
        "category": "DROPPER",
        "severity": "SEV_040_HIGH",
        "window": "15 minutes", "cron": "*/15 * * * *",
        "query": ('dataset = xdr_data | filter event_type = ENUM.PROCESS and action_process_image_sha256 != null '
                  '| alter sha = lowercase(action_process_image_sha256) '
                  '| fields _time, agent_id, agent_hostname, sha, action_process_image_name, action_process_image_path, '
                  'action_process_image_command_line, actor_process_image_name, actor_effective_username '
                  f'| join type = inner ({IOCS} and sha256 != null | fields sha256, action, campaigns, malware, tb_ioc_score, primary_source, tb_url) '
                  'as tb tb.sha256 = sha '
                  '| comp count() as executions, min(_time) as first_time, max(_time) as last_time by agent_id, agent_hostname, sha, '
                  'action_process_image_name, action_process_image_path, actor_process_image_name, actor_effective_username, '
                  'action, tb_ioc_score, primary_source, tb_url'),
        "fields": {"agent_hostname": "agent_hostname", "agent_id": "agent_id", "action_process_image_sha256": "sha",
                   "action_process_image_name": "action_process_image_name", "action_process_image_path": "action_process_image_path",
                   "actor_process_image_name": "actor_process_image_name", "actor_effective_username": "actor_effective_username"},
        "mitre": {"TA0002 - Execution": ["T1204 - User Execution"]},
    },
    {
        "name": "Threat Brief - Reported software artifact installed (Cortex AES)",
        "description": "Cortex AES sees, on an endpoint, a package, extension, MCP server or model reported as malicious or "
                       "compromised by Threat Brief. Requires the Cortex AES (Koi) data source.",
        "category": "DROPPER",
        "severity": "SEV_040_HIGH",
        "window": "1 hours", "cron": "0 * * * *",
        "query": ('dataset = koi_koi_raw | filter source_log_type = "Audit" and type = "extensions" '
                  'and action in ("installed", "updated") '
                  '| alter koi_join_key = lowercase(concat(coalesce(marketplace, platform), ":", '
                  'if(marketplace in ("vsc", "cursor"), object_name, object_id))) '
                  '| join type = inner (dataset = threatbrief_artifacts_raw | dedup story_id by desc ingested_at '
                  '| filter koi_join_key != null and aes_action = "block" '
                  '| fields koi_join_key, artifact_version, artifact_status, incident_category, tb_url) as tb tb.koi_join_key = koi_join_key '
                  '| filter artifact_version = null or artifact_version = item_version '
                  '| comp count() as events, max(_time) as last_time by hostname, platform, marketplace, object_name, item_version, '
                  'artifact_status, incident_category, tb_url'),
        "fields": {"agent_hostname": "hostname"},
        "mitre": {"TA0001 - Initial Access": ["T1195 - Supply Chain Compromise"]},
    },
    {
        "name": "Threat Brief - Exploited CVE present on assets",
        "description": "A CVE that Threat Brief reports as exploited (or listed in CISA KEV) affects assets in the "
                       "vulnerability assessment data of the tenant.",
        "category": "OTHER",
        "severity": "SEV_030_MEDIUM",
        "window": "1 days", "cron": "15 9 * * *",
        "query": ('dataset = va_cves | filter affected_hosts_count > 0 '
                  '| fields cve_id, name, severity, affected_hosts_count, affected_hosts, affected_products '
                  '| join type = inner (dataset = threatbrief_vulns_raw | dedup story_id by desc ingested_at '
                  '| filter exploitation_status = "exploited" or kev = true '
                  '| fields cve_id as tb_cve, kev, kev_due_date, kev_overdue, epss_score, risk_score_tb, tb_url) as tb tb.tb_cve = cve_id '
                  '| fields cve_id, name, severity, affected_hosts_count, affected_products, kev, kev_due_date, kev_overdue, '
                  'epss_score, risk_score_tb, tb_url'),
        "fields": {},
        "mitre": {"TA0001 - Initial Access": ["T1190 - Exploit Public-Facing Application"]},
    },
]

BASE_FIELDS = ["actor_process_image_name", "actor_process_image_path", "actor_process_command_line", "agent_device_domain",
               "actor_process_image_sha256", "agent_hostname", "action_local_ip", "action_remote_ip", "action_remote_port",
               "actor_effective_username"]


def build() -> list[str]:
    """Writes tools/core_rules.json: the five core rules as /public_api/v1/correlations/insert payloads (minus rule_id and
    is_enabled, set by the Detection Manager). Custom packs cannot ship correlation rules: the manager creates them."""
    out, phrases = [], []
    for r in RULES:
        rid = str(uuid.uuid5(NS, r["name"]))
        fields = {f: None for f in BASE_FIELDS}
        fields.update(r["fields"])
        q = inline(r["query"])
        out.append({
            "uuid": rid, "name": r["name"].replace("Threat Brief - ", "TB - Core - "), "severity": r["severity"], "xql_query": q,
            "description": r["description"] + " Threat Brief data is experimental CTI (TLP:CLEAR): validate before automatic response.",
            "action": "ALERTS", "dataset": "alerts", "alert_name": r["name"], "alert_category": r["category"],
            "alert_type": None, "alert_description": r["description"], "alert_domain": "DOMAIN_SECURITY", "alert_fields": fields,
            "execution_mode": "SCHEDULED", "search_window": r["window"], "simple_schedule": None, "timezone": "UTC",
            "crontab": r["cron"], "suppression_enabled": True, "suppression_duration": "1 hours",
            "suppression_fields": [v for v in r["fields"].values()][:2] or ["cve_id"], "user_defined_severity": None,
            "user_defined_category": None, "mitre_defs": r["mitre"], "investigation_query_link": None,
            "drilldown_query_timeframe": "ALERT", "mapping_strategy": "CUSTOM", "lookup_mapping": None,
        })
        phrases.append(q)
    (ROOT / "tools" / "core_rules.json").write_text(json.dumps(out, indent=1) + "\n", "utf-8")
    (ROOT / "tools" / "correlation_queries.json").write_text(json.dumps(phrases, indent=1) + "\n", "utf-8")
    return phrases


if __name__ == "__main__":
    print(len(build()), "rules")


def embed() -> None:
    """Writes the core rules and the dashboards version into the Detection Manager source."""
    import re as _re
    src = ROOT / "Packs" / "ThreatBrief" / "Integrations" / "ThreatBriefDetectionManager" / "ThreatBriefDetectionManager.py"
    rules = json.loads((ROOT / "tools" / "core_rules.json").read_text("utf-8"))
    from build_dashboards import VERSION
    blob = json.dumps(rules, separators=(",", ":"))
    assert "'''" not in blob
    text = src.read_text("utf-8")
    text = _re.sub(r"CORE_RULES: list\[dict\] = json\.loads\(r'''.*?'''\)",
                   lambda m: f"CORE_RULES: list[dict] = json.loads(r'''{blob}''')", text, flags=_re.S)
    text = _re.sub(r'DASHBOARDS_FILE_VERSION = "[^"]*"', f'DASHBOARDS_FILE_VERSION = "{VERSION}"', text)
    src.write_text(text, "utf-8")


if __name__ == "__main__":
    embed()
    print("embedded")
