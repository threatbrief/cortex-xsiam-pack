import demistomock as demisto  # noqa: F401
from CommonServerPython import *  # noqa: F401

import hashlib
import json
import re
import time
from datetime import datetime, timezone
from typing import Any

""" Threat Brief Detection Manager

Keeps the Threat Brief detection content of the tenant up to date, without ever enabling anything:
- sync: correlation rules, XQL BIOCs and XQL library queries are created DISABLED from the published Threat Brief rules
  (plus the five core rules of the pack). An analyst enables a rule with one click.
- review: weekly quality review of every Threat Brief rule on the tenant (hits, false positives, broken queries,
  upstream changes, retired rules, dashboards version).
- enrich: adds the Threat Brief context (article, verdicts, score) as a comment on new Threat Brief alerts.

Ownership: an object belongs to Threat Brief when its description (rules) or comment (BIOCs) carries the marker
[tb:<uuid>:<sig>:<qhash>]. Objects without the marker are never read, changed or deleted.
"""

MARK_RE = re.compile(r"\[tb:([0-9a-f-]{36}):([0-9a-f]{12}):([0-9a-f]{12})\]")
PREFIX = "TB - "
LIBRARY_BATCH = 5
LIBRARY_PREFIX = "TB XQL - "
DATASET_RE = re.compile(r"\bdataset\s*(?:=\s*([\w.]+)|in\s*\(([^)]*)\))", re.I)
NOT_APPLICABLE = re.compile(r"unknown field|dataset[s]? not found|unknown dataset|does not exist", re.I)
LIBRARY_TAG = "ThreatBrief"
CR_FIELDS = ["rule_id", "name", "severity", "xql_query", "is_enabled", "description", "action", "dataset", "alert_name",
             "alert_category", "alert_type", "alert_description", "alert_domain", "alert_fields", "execution_mode",
             "search_window", "simple_schedule", "timezone", "crontab", "suppression_enabled", "suppression_duration",
             "suppression_fields", "user_defined_severity", "user_defined_category", "mitre_defs", "investigation_query_link",
             "drilldown_query_timeframe", "mapping_strategy", "lookup_mapping"]
CORE_RULES: list[dict] = json.loads(r'''[{"uuid":"43ec0294-4350-564f-98a7-2bfaf399882d","name":"TB - Core - Endpoint connection to a Threat Brief IP","severity":"SEV_040_HIGH","xql_query":"dataset = xdr_data | filter event_type = ENUM.NETWORK and action_remote_ip != null | fields _time, agent_id, agent_hostname, action_remote_ip, action_remote_port, actor_process_image_name, actor_process_image_path, actor_process_image_sha256, actor_process_command_line, actor_effective_username | join type = inner (dataset = threatbrief_iocs_raw | alter campaigns = json_extract_scalar_array(campaigns, \"$\") | dedup story_id by desc ingested_at | filter ioc_status = \"active\" and action in (\"block\", \"hunt\") and ip != null | fields ip, action, confidence, campaigns, tb_ioc_score, primary_source, tb_url) as tb tb.ip = action_remote_ip | comp count() as connections, min(_time) as first_time, max(_time) as last_time by agent_id, agent_hostname, action_remote_ip, actor_process_image_name, actor_process_image_path, actor_process_image_sha256, actor_effective_username, action, tb_ioc_score, primary_source, tb_url","description":"An endpoint opened a network connection to an IP address listed as active by Threat Brief (action block or hunt). Review the Threat Brief article before any automatic response. Threat Brief data is experimental CTI (TLP:CLEAR): validate before automatic response.","action":"ALERTS","dataset":"alerts","alert_name":"Threat Brief - Endpoint connection to a Threat Brief IP","alert_category":"INFILTRATION","alert_type":null,"alert_description":"An endpoint opened a network connection to an IP address listed as active by Threat Brief (action block or hunt). Review the Threat Brief article before any automatic response.","alert_domain":"DOMAIN_SECURITY","alert_fields":{"actor_process_image_name":"actor_process_image_name","actor_process_image_path":"actor_process_image_path","actor_process_command_line":null,"agent_device_domain":null,"actor_process_image_sha256":"actor_process_image_sha256","agent_hostname":"agent_hostname","action_local_ip":null,"action_remote_ip":"action_remote_ip","action_remote_port":null,"actor_effective_username":"actor_effective_username","agent_id":"agent_id"},"execution_mode":"SCHEDULED","search_window":"15 minutes","simple_schedule":null,"timezone":"UTC","crontab":"*/15 * * * *","suppression_enabled":true,"suppression_duration":"1 hours","suppression_fields":["agent_hostname","agent_id"],"user_defined_severity":null,"user_defined_category":null,"mitre_defs":{"TA0011 - Command and Control":["T1071 - Application Layer Protocol"]},"investigation_query_link":null,"drilldown_query_timeframe":"ALERT","mapping_strategy":"CUSTOM","lookup_mapping":null},{"uuid":"993f690d-b86d-5d7e-be90-4ef2fece5533","name":"TB - Core - DNS query for a Threat Brief domain","severity":"SEV_040_HIGH","xql_query":"dataset = xdr_data | filter dns_query_name != null | alter qname = lowercase(dns_query_name) | fields _time, agent_id, agent_hostname, qname, actor_process_image_name, actor_process_image_path, actor_effective_username | join type = inner (dataset = threatbrief_iocs_raw | alter campaigns = json_extract_scalar_array(campaigns, \"$\") | dedup story_id by desc ingested_at | filter ioc_status = \"active\" and action in (\"block\", \"hunt\") and domain != null | fields domain, action, confidence, campaigns, tb_ioc_score, primary_source, tb_url) as tb tb.domain = qname | comp count() as queries, min(_time) as first_time, max(_time) as last_time by agent_id, agent_hostname, qname, actor_process_image_name, actor_process_image_path, actor_effective_username, action, tb_ioc_score, primary_source, tb_url","description":"An endpoint resolved a domain listed as active by Threat Brief (action block or hunt). Review the Threat Brief article before any automatic response. Threat Brief data is experimental CTI (TLP:CLEAR): validate before automatic response.","action":"ALERTS","dataset":"alerts","alert_name":"Threat Brief - DNS query for a Threat Brief domain","alert_category":"INFILTRATION","alert_type":null,"alert_description":"An endpoint resolved a domain listed as active by Threat Brief (action block or hunt). Review the Threat Brief article before any automatic response.","alert_domain":"DOMAIN_SECURITY","alert_fields":{"actor_process_image_name":"actor_process_image_name","actor_process_image_path":"actor_process_image_path","actor_process_command_line":null,"agent_device_domain":null,"actor_process_image_sha256":null,"agent_hostname":"agent_hostname","action_local_ip":null,"action_remote_ip":null,"action_remote_port":null,"actor_effective_username":"actor_effective_username","agent_id":"agent_id","dns_query_name":"qname"},"execution_mode":"SCHEDULED","search_window":"15 minutes","simple_schedule":null,"timezone":"UTC","crontab":"*/15 * * * *","suppression_enabled":true,"suppression_duration":"1 hours","suppression_fields":["agent_hostname","agent_id"],"user_defined_severity":null,"user_defined_category":null,"mitre_defs":{"TA0011 - Command and Control":["T1071.004 - Application Layer Protocol: DNS"]},"investigation_query_link":null,"drilldown_query_timeframe":"ALERT","mapping_strategy":"CUSTOM","lookup_mapping":null},{"uuid":"4bc6d312-a6b7-5630-a2db-fcb75933cbb5","name":"TB - Core - Process with a Threat Brief file hash","severity":"SEV_040_HIGH","xql_query":"dataset = xdr_data | filter event_type = ENUM.PROCESS and action_process_image_sha256 != null | alter sha = lowercase(action_process_image_sha256) | fields _time, agent_id, agent_hostname, sha, action_process_image_name, action_process_image_path, action_process_image_command_line, actor_process_image_name, actor_effective_username | join type = inner (dataset = threatbrief_iocs_raw | alter malware = json_extract_scalar_array(malware, \"$\"), campaigns = json_extract_scalar_array(campaigns, \"$\") | dedup story_id by desc ingested_at | filter ioc_status = \"active\" and action in (\"block\", \"hunt\") and sha256 != null | fields sha256, action, campaigns, malware, tb_ioc_score, primary_source, tb_url) as tb tb.sha256 = sha | comp count() as executions, min(_time) as first_time, max(_time) as last_time by agent_id, agent_hostname, sha, action_process_image_name, action_process_image_path, actor_process_image_name, actor_effective_username, action, tb_ioc_score, primary_source, tb_url","description":"A process whose SHA-256 is listed as active by Threat Brief started on an endpoint. Threat Brief data is experimental CTI (TLP:CLEAR): validate before automatic response.","action":"ALERTS","dataset":"alerts","alert_name":"Threat Brief - Process with a Threat Brief file hash","alert_category":"DROPPER","alert_type":null,"alert_description":"A process whose SHA-256 is listed as active by Threat Brief started on an endpoint.","alert_domain":"DOMAIN_SECURITY","alert_fields":{"actor_process_image_name":"actor_process_image_name","actor_process_image_path":null,"actor_process_command_line":null,"agent_device_domain":null,"actor_process_image_sha256":null,"agent_hostname":"agent_hostname","action_local_ip":null,"action_remote_ip":null,"action_remote_port":null,"actor_effective_username":"actor_effective_username","agent_id":"agent_id","action_process_image_sha256":"sha","action_process_image_name":"action_process_image_name","action_process_image_path":"action_process_image_path"},"execution_mode":"SCHEDULED","search_window":"15 minutes","simple_schedule":null,"timezone":"UTC","crontab":"*/15 * * * *","suppression_enabled":true,"suppression_duration":"1 hours","suppression_fields":["agent_hostname","agent_id"],"user_defined_severity":null,"user_defined_category":null,"mitre_defs":{"TA0002 - Execution":["T1204 - User Execution"]},"investigation_query_link":null,"drilldown_query_timeframe":"ALERT","mapping_strategy":"CUSTOM","lookup_mapping":null},{"uuid":"96ccc169-6f31-5f03-a1cc-94c13d0bcd1b","name":"TB - Core - Reported software artifact installed (Cortex AES)","severity":"SEV_040_HIGH","xql_query":"dataset = koi_koi_raw | filter source_log_type = \"Audit\" and type = \"extensions\" and action in (\"installed\", \"updated\") | alter koi_join_key = lowercase(concat(coalesce(marketplace, platform), \":\", if(marketplace in (\"vsc\", \"cursor\"), object_name, object_id))) | join type = inner (dataset = threatbrief_artifacts_raw | dedup story_id by desc ingested_at | filter koi_join_key != null and aes_action = \"block\" | fields koi_join_key, artifact_version, artifact_status, incident_category, tb_url) as tb tb.koi_join_key = koi_join_key | filter artifact_version = null or artifact_version = item_version | comp count() as events, max(_time) as last_time by hostname, platform, marketplace, object_name, item_version, artifact_status, incident_category, tb_url","description":"Cortex AES sees, on an endpoint, a package, extension, MCP server or model reported as malicious or compromised by Threat Brief. Requires the Cortex AES (Koi) data source. Threat Brief data is experimental CTI (TLP:CLEAR): validate before automatic response.","action":"ALERTS","dataset":"alerts","alert_name":"Threat Brief - Reported software artifact installed (Cortex AES)","alert_category":"DROPPER","alert_type":null,"alert_description":"Cortex AES sees, on an endpoint, a package, extension, MCP server or model reported as malicious or compromised by Threat Brief. Requires the Cortex AES (Koi) data source.","alert_domain":"DOMAIN_SECURITY","alert_fields":{"actor_process_image_name":null,"actor_process_image_path":null,"actor_process_command_line":null,"agent_device_domain":null,"actor_process_image_sha256":null,"agent_hostname":"hostname","action_local_ip":null,"action_remote_ip":null,"action_remote_port":null,"actor_effective_username":null},"execution_mode":"SCHEDULED","search_window":"1 hours","simple_schedule":null,"timezone":"UTC","crontab":"0 * * * *","suppression_enabled":true,"suppression_duration":"1 hours","suppression_fields":["hostname"],"user_defined_severity":null,"user_defined_category":null,"mitre_defs":{"TA0001 - Initial Access":["T1195 - Supply Chain Compromise"]},"investigation_query_link":null,"drilldown_query_timeframe":"ALERT","mapping_strategy":"CUSTOM","lookup_mapping":null},{"uuid":"593eaa0b-179e-5dd5-9c96-6d8780fcecab","name":"TB - Core - Exploited CVE present on assets","severity":"SEV_030_MEDIUM","xql_query":"dataset = va_cves | filter affected_hosts_count > 0 | fields cve_id, name, severity, affected_hosts_count, affected_hosts, affected_products | join type = inner (dataset = threatbrief_vulns_raw | dedup story_id by desc ingested_at | filter exploitation_status = \"exploited\" or kev = true | fields cve_id as tb_cve, kev, kev_due_date, kev_overdue, epss_score, risk_score_tb, tb_url) as tb tb.tb_cve = cve_id | fields cve_id, name, severity, affected_hosts_count, affected_products, kev, kev_due_date, kev_overdue, epss_score, risk_score_tb, tb_url","description":"A CVE that Threat Brief reports as exploited (or listed in CISA KEV) affects assets in the vulnerability assessment data of the tenant. Threat Brief data is experimental CTI (TLP:CLEAR): validate before automatic response.","action":"ALERTS","dataset":"alerts","alert_name":"Threat Brief - Exploited CVE present on assets","alert_category":"OTHER","alert_type":null,"alert_description":"A CVE that Threat Brief reports as exploited (or listed in CISA KEV) affects assets in the vulnerability assessment data of the tenant.","alert_domain":"DOMAIN_SECURITY","alert_fields":{"actor_process_image_name":null,"actor_process_image_path":null,"actor_process_command_line":null,"agent_device_domain":null,"actor_process_image_sha256":null,"agent_hostname":null,"action_local_ip":null,"action_remote_ip":null,"action_remote_port":null,"actor_effective_username":null},"execution_mode":"SCHEDULED","search_window":"1 days","simple_schedule":null,"timezone":"UTC","crontab":"15 9 * * *","suppression_enabled":true,"suppression_duration":"1 hours","suppression_fields":["cve_id"],"user_defined_severity":null,"user_defined_category":null,"mitre_defs":{"TA0001 - Initial Access":["T1190 - Exploit Public-Facing Application"]},"investigation_query_link":null,"drilldown_query_timeframe":"ALERT","mapping_strategy":"CUSTOM","lookup_mapping":null}]''')
DASHBOARDS_FILE_VERSION = "1.2.0"


def h12(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()[:12]


def marker(uuid: str, sig: str, query: str) -> str:
    return f"[tb:{uuid}:{sig}:{h12(query)}]"


def parse_marker(text: str | None) -> tuple[str, str, str] | None:
    m = MARK_RE.search(text or "")
    return (m.group(1), m.group(2), m.group(3)) if m else None


""" CLIENTS """


class TBClient(BaseClient):
    def __init__(self, url: str, key: str, verify: bool, proxy: bool):
        super().__init__(base_url=url.rstrip("/") + "/api/v1/xsiam", verify=verify, proxy=proxy,
                         headers={"Authorization": f"Bearer {key}", "Accept": "application/json"})

    def rules(self, days: int) -> dict:
        return self._http_request("GET", "/rules", params={"days": days})

    def schema(self) -> dict:
        return self._http_request("GET", "/schema")


class XClient(BaseClient):
    """Public API of the tenant (correlation rules, BIOCs, XQL library, XQL queries, alerts)."""

    def __init__(self, url: str, key_id: str, key: str, verify: bool, proxy: bool):
        super().__init__(base_url=url.rstrip("/"), verify=verify, proxy=proxy,
                         headers={"Authorization": key, "x-xdr-auth-id": str(key_id), "Content-Type": "application/json"})

    def post(self, path: str, body: dict, ok_codes=(200, 207)) -> dict:
        return self._http_request("POST", path, json_data=body, ok_codes=ok_codes, resp_type="json")

    def _list(self, path: str) -> list[dict]:
        out, start = [], 0
        while True:
            r = self.post(path, {"request_data": {"extended_view": True, "filters": [], "search_from": start, "search_to": start + 100}})
            r = r.get("reply", r)
            objs = r.get("objects") or []
            out += objs
            if len(objs) < 100:
                return out
            start += 100

    def correlations(self) -> list[dict]:
        return self._list("/public_api/v1/correlations/get")

    def biocs(self) -> list[dict]:
        return self._list("/public_api/v1/bioc/get")

    def insert_correlations(self, rules: list[dict]) -> dict:
        return self.post("/public_api/v1/correlations/insert", {"request_data": rules}, ok_codes=(200, 207, 400))

    def delete_correlation(self, rule_id: int) -> dict:
        return self.post("/public_api/v1/correlations/delete",
                         {"request_data": {"filters": [{"field": "rule_id", "operator": "EQ", "value": rule_id}]}})

    def insert_biocs(self, biocs: list[dict]) -> dict:
        return self.post("/public_api/v1/bioc/insert", {"request_data": biocs}, ok_codes=(200, 207, 400))

    def delete_bioc(self, name: str) -> dict:
        return self.post("/public_api/v1/bioc/delete",
                         {"request_data": {"filters": [{"field": "name", "operator": "EQ", "value": name}]}})

    def library(self) -> list[dict]:
        r = self.post("/public_api/xql_library/get", {"request_data": {"extended_view": True, "xql_query_tags": [LIBRARY_TAG]}})
        return (r.get("reply") or {}).get("xql_queries") or []

    def library_upsert(self, queries: list[dict]) -> dict:
        return self.post("/public_api/xql_library/insert", {"request_data": {"xql_queries_override": True,
                                                                             "xql_queries": queries, "xql_query_tags": [LIBRARY_TAG]}})

    def library_delete(self, names: list[str]) -> dict:
        return self.post("/public_api/xql_library/delete", {"request_data": {"xql_query_names": names}})

    def xql(self, query: str, minutes: int, limit: int = 1000) -> dict:
        """Runs an XQL query and returns {status, data, error}."""
        r = self._http_request("POST", "/public_api/v1/xql/start_xql_query", ok_codes=(200, 400, 403, 500), resp_type="response",
                               json_data={"request_data": {"query": query, "timeframe": {"relativeTime": minutes * 60000}}})
        if r.status_code != 200:
            return {"status": "FAIL", "data": [], "error": r.text[:300]}
        qid = r.json().get("reply")
        for _ in range(90):
            res = self.post("/public_api/v1/xql/get_query_results",
                            {"request_data": {"query_id": qid, "pending_flag": True, "limit": limit}})
            rep = res.get("reply") or {}
            if rep.get("status") != "PENDING":
                return {"status": rep.get("status"), "data": (rep.get("results") or {}).get("data") or [],
                        "error": rep.get("error")}
            time.sleep(2)
        return {"status": "TIMEOUT", "data": [], "error": None}

    def dataset_exists(self, name: str) -> bool:
        """A dataset the tenant does not hold answers 403 "Datasets not found" before running anything."""
        r = self._http_request("POST", "/public_api/v1/xql/start_xql_query", ok_codes=(200, 400, 403, 500), resp_type="response",
                               json_data={"request_data": {"query": f"dataset = {name} | limit 1", "timeframe": {"relativeTime": 60000}}})
        return not (r.status_code == 403 and "not found" in r.text.lower())

    def comment_alert(self, alert_id: int, comment: str) -> bool:
        try:
            self.post("/public_api/v1/alerts/update_alerts",
                      {"request_data": {"alert_id_list": [str(alert_id)], "update_data": {"comment": comment}}})
            return True
        except Exception as exc:  # noqa: BLE001
            demisto.debug(f"comment on alert {alert_id} failed: {exc}")
            return False


""" DESIRED STATE """


def query_datasets(query: str) -> list[str]:
    out: list[str] = []
    for one, many in DATASET_RE.findall(query or ""):
        out += [one] if one else [d.strip() for d in many.split(",") if d.strip()]
    return sorted(set(out))


def missing_datasets(x, query: str, cache: dict) -> list[str]:
    miss = []
    for ds in query_datasets(query):
        if ds not in cache:
            cache[ds] = x.dataset_exists(ds)
        if not cache[ds]:
            miss.append(ds)
    return miss


def rule_sig(r: dict) -> str:
    return h12("|".join([r.get("query") or r.get("xql_query") or "", r.get("title") or r.get("name") or "",
                         r.get("level") or r.get("severity") or ""]))


def tb_name(title: str, uuid: str, size: int = 140) -> str:
    return f"{PREFIX}{(title or 'rule').strip()[:size]} ({uuid[:8]})"


def desired(tb: dict) -> list[dict]:
    """Every Threat Brief rule the tenant should hold: core rules + published rules."""
    out = []
    for c in CORE_RULES:
        defs = c.get("mitre_defs") or {}
        techs = list(dict.fromkeys(t for v in defs.values() for t in v))
        out.append({"uuid": c["uuid"], "kind": "correlation", "name": c["name"], "sig": rule_sig(c), "query": c["xql_query"],
                    "core": c, "title": c["alert_name"], "url": "https://tlpclear.fr", "description": c["description"],
                    "severity": c["severity"], "mitre": {"defs": defs, "techniques": techs, "tactics": list(defs)[:3]}})
    for r in tb.get("rules") or []:
        out.append({"uuid": r["uuid"], "kind": r["target"], "name": tb_name(r["title"], r["uuid"]), "sig": rule_sig(r),
                    "query": r["query"], "title": r["title"], "url": r.get("tb_url") or "", "description": r.get("description") or "",
                    "severity": r["xsiam_severity"], "bioc_severity": r["bioc_severity"], "attack": r.get("attack") or [],
                    "false_positives": r.get("false_positives") or [], "mitre": r.get("mitre") or {}})
    return out


def describe(d: dict) -> str:
    fp = ("False positives: " + "; ".join(d.get("false_positives") or []) + ". ") if d.get("false_positives") else ""
    att = ("ATT&CK: " + ", ".join(d.get("attack") or []) + ". ") if d.get("attack") else ""
    text = (f"{d['description'][:1500]} {att}{fp}Threat Brief rule, experimental (DRL 1.1): review before enabling. "
            f"{d['url']} ")
    return text + marker(d["uuid"], d["sig"], d["query"])


def cr_payload(d: dict, rule_id: int | None, enabled: bool) -> dict:
    if d.get("core"):
        p = {k: d["core"].get(k) for k in CR_FIELDS if k in d["core"]}
        p["description"] = d["core"]["description"] + " " + marker(d["uuid"], d["sig"], d["query"])
    else:
        p = {"name": d["name"], "severity": d["severity"], "xql_query": d["query"], "description": describe(d), "action": "ALERTS",
             "dataset": "alerts", "alert_name": d["name"], "alert_category": "OTHER", "alert_type": None,
             "alert_description": (d["description"] or d["title"])[:900] + f" {d['url']}", "alert_domain": "DOMAIN_SECURITY",
             "alert_fields": {}, "execution_mode": "SCHEDULED", "search_window": "1 hours", "simple_schedule": None,
             "timezone": "UTC", "crontab": "0 * * * *", "suppression_enabled": True, "suppression_duration": "24 hours",
             "suppression_fields": None, "user_defined_severity": None, "user_defined_category": None,
             "mitre_defs": (d.get("mitre") or {}).get("defs") or None,
             "investigation_query_link": None, "drilldown_query_timeframe": "ALERT", "mapping_strategy": "AUTO",
             "lookup_mapping": None}
    p["rule_id"] = rule_id
    p["is_enabled"] = enabled
    return {k: p.get(k) for k in CR_FIELDS}


def bioc_payload(d: dict) -> dict:
    return {"name": d["name"], "type": "OTHER", "severity": d.get("bioc_severity") or "SEV_030_MEDIUM", "comment": describe(d)[-950:],
            "status": "disabled", "is_xql": True, "indicator": d["query"],
            "mitre_tactic_id_and_name": (d.get("mitre") or {}).get("tactics") or [],
            "mitre_technique_id_and_name": (d.get("mitre") or {}).get("techniques") or []}


def _mitre_ids(labels) -> set[str]:
    return {str(x).split(" - ")[0].strip().upper() for x in labels or [] if x and str(x).strip()}


def mitre_needed(current: dict | list | None, d: dict) -> bool:
    """True when the MITRE mapping of an existing object should be written: it is empty, or it holds the same techniques
    as Threat Brief in another format (older labels). A mapping with other techniques was chosen by an analyst: kept."""
    want = d.get("mitre") or {}
    if not want.get("techniques"):
        return False
    if isinstance(current, dict):  # correlation rule: {tactic: [techniques]}
        cur_t = [t for v in current.values() for t in (v or [])]
        if not _mitre_ids(cur_t):
            return True
        same = {k: sorted(v) for k, v in current.items() if v} == {k: sorted(v) for k, v in want["defs"].items()}
        return _mitre_ids(cur_t) == _mitre_ids(want["techniques"]) and not same
    cur_t = [t for t in current or [] if t]  # BIOC: list of techniques
    if not cur_t:
        return True
    return _mitre_ids(cur_t) == _mitre_ids(want["techniques"]) and sorted(cur_t) != sorted(want["techniques"])


def _errors(resp: dict) -> list[str]:
    return [str(e.get("status") if isinstance(e, dict) else e) for e in (resp.get("errors") or [])]


""" SYNC """


def sync(tb: TBClient, x: XClient, params: dict, dry_run: bool) -> dict:
    days = arg_to_number(params.get("daily_days")) or 30
    want = desired(tb.rules(days))
    use_bioc = argToBoolean(params.get("sync_bioc", True))
    if not use_bioc:
        for d in want:
            d["kind"] = "correlation" if d["kind"] == "bioc" else d["kind"]
    rep: dict[str, list] = {k: [] for k in ("created", "updated", "deleted", "disabled_retired", "update_available",
                                             "modified_locally", "waiting_for_data_source", "errors", "not_applicable",
                                             "fallback_to_correlation", "mitre_updated", "mitre_pending")}
    ds_cache: dict[str, bool] = {}

    have_cr = {m[0]: (r, m) for r in x.correlations() if (m := parse_marker(r.get("description")))}
    have_bioc = {m[0]: (r, m) for r in x.biocs() if (m := parse_marker(r.get("comment")))} if use_bioc else {}
    want_ids = {d["uuid"] for d in want}

    def insert_cr(payload: dict, name: str) -> bool:
        # only a new rule needs the data source: XSIAM accepts updates of an existing rule whose dataset is gone
        miss = missing_datasets(x, payload["xql_query"], ds_cache) if payload.get("rule_id") is None else []
        if miss:  # the tenant does not collect this data source yet: created automatically once the dataset exists
            rep["waiting_for_data_source"].append(f"{name}: {', '.join(miss)}")
            return False
        errs = _errors(x.insert_correlations([payload]))
        if errs and any("mapping AUTO" in e for e in errs):  # AUTO mapping is refused for some datasets
            payload = dict(payload, mapping_strategy="CUSTOM", alert_fields={})
            errs = _errors(x.insert_correlations([payload]))
        for e in errs:  # a rule written for a data source this tenant does not collect is not an error of the sync
            rep["not_applicable" if NOT_APPLICABLE.search(e) else "errors"].append(f"{name}: {e}")
        return not errs

    def handle_cr(d: dict) -> None:
        cur = have_cr.get(d["uuid"])
        if not cur:
            if dry_run or insert_cr(cr_payload(d, None, False), d["name"]):
                rep["created"].append(("correlation", d["name"]))
            return
        r, (uuid, sig, qh) = cur
        if h12(r.get("xql_query") or "") != qh:
            rep["modified_locally"].append(("correlation", r["name"]))
            return
        need = mitre_needed(r.get("mitre_defs"), d)
        if r.get("is_enabled"):
            if sig != d["sig"]:
                rep["update_available"].append(("correlation", r["name"]))
            if need:  # MITRE only: the enabled rule keeps its query, state and every other setting
                p = {k: r.get(k) for k in CR_FIELDS}
                p.update(mitre_defs=d["mitre"]["defs"], is_enabled=True)
                errs = [] if dry_run else _errors(x.insert_correlations([p]))
                (rep["errors"].extend(f"{r['name']}: {e}" for e in errs) if errs
                 else rep["mitre_updated"].append(("correlation", r["name"] + " (enabled, MITRE only)")))
            return
        if sig == d["sig"] and not need:
            return
        if dry_run or insert_cr(cr_payload(d, r["rule_id"], False), d["name"]):
            rep["updated" if sig != d["sig"] else "mitre_updated"].append(("correlation", d["name"]))

    def switch_from(other: dict, kind: str, d: dict) -> bool:
        """The rule now targets the other kind (e.g. a correlation rule that can now be a BIOC). True when the old object
        was removed (or never existed) and the new one may be created; never touches an enabled or modified object."""
        cur = other.get(d["uuid"])
        if not cur:
            return True
        r, (_uuid, sig, qh) = cur
        q = r.get("xql_query") if kind == "correlation" else r.get("indicator")
        q = q if isinstance(q, str) else json.dumps(q)
        enabled = r.get("is_enabled") if kind == "correlation" else str(r.get("status", "")).lower() == "enabled"
        if h12(q or "") != qh:
            rep["modified_locally"].append((kind, r["name"]))
            return False
        if enabled:
            rep["update_available"].append((kind, r["name"] + f" (now delivered as a {d['kind']}: review it)"))
            return False
        if kind == "correlation" and sig == d["sig"]:
            # an earlier fallback: the tenant refused this query as a BIOC, the correlation rule stays (MITRE kept current)
            if mitre_needed(r.get("mitre_defs"), d):
                fb = dict(d, kind="correlation")
                if dry_run or insert_cr(cr_payload(fb, r["rule_id"], False), d["name"]):
                    rep["mitre_updated"].append(("correlation", d["name"]))
            return False
        if not dry_run:
            x.delete_correlation(r["rule_id"]) if kind == "correlation" else x.delete_bioc(r["name"])
        other.pop(d["uuid"])
        rep["deleted"].append((kind, r["name"] + f" (replaced by a {d['kind']})"))
        return True

    for d in want:
        if d["kind"] == "correlation":
            if use_bioc and not switch_from(have_bioc, "bioc", d):
                continue
            handle_cr(d)
            continue
        if not have_bioc.get(d["uuid"]) and not switch_from(have_cr, "correlation", d):
            continue
        cur = have_bioc.get(d["uuid"])
        if cur:
            r, (uuid, sig, qh) = cur
            ind = r.get("indicator") if isinstance(r.get("indicator"), str) else json.dumps(r.get("indicator"))
            enabled = str(r.get("status", "")).lower() == "enabled"
            if h12(ind or "") != qh:
                rep["modified_locally"].append(("bioc", r["name"]))
                continue
            need = mitre_needed(r.get("mitre_technique_id_and_name"), d)
            if enabled:
                if sig != d["sig"]:
                    rep["update_available"].append(("bioc", r["name"]))
                if need:  # recreating an enabled BIOC would lose its exceptions and history: the analyst adds MITRE
                    rep["mitre_pending"].append(("bioc", r["name"] + ": " + ", ".join(d["mitre"]["techniques"])))
                continue
            if sig == d["sig"] and not need:
                continue
            # the BIOC update API refuses existing rule ids: a disabled BIOC is deleted and recreated
            rep["updated" if sig != d["sig"] else "mitre_updated"].append(("bioc", d["name"]))
            if not dry_run:
                x.delete_bioc(r["name"])
        else:
            rep["created"].append(("bioc", d["name"]))
        if not dry_run:
            res = x.insert_biocs([bioc_payload(d)])
            if _errors(res):  # query not accepted as a BIOC: same rule as a disabled correlation rule
                rep["fallback_to_correlation"].append(d["name"])
                d["kind"] = "correlation"
                handle_cr(d)

    for uuid, (r, m) in have_cr.items():
        if uuid in want_ids:
            continue
        if h12(r.get("xql_query") or "") != m[2]:  # edited by an analyst: theirs now, never disabled nor deleted
            rep["modified_locally"].append(("correlation", r["name"] + " (retired upstream)"))
            continue
        if r.get("is_enabled"):
            rep["disabled_retired"].append(("correlation", r["name"]))
            if not dry_run:
                p = {k: r.get(k) for k in CR_FIELDS}
                p["is_enabled"] = False
                x.insert_correlations([p])
        else:
            rep["deleted"].append(("correlation", r["name"]))
            if not dry_run:
                x.delete_correlation(r["rule_id"])
    for uuid, (r, m) in have_bioc.items():
        if uuid in want_ids:
            continue
        ind = r.get("indicator") if isinstance(r.get("indicator"), str) else json.dumps(r.get("indicator"))
        if h12(ind or "") != m[2]:
            rep["modified_locally"].append(("bioc", r["name"] + " (retired upstream)"))
            continue
        if str(r.get("status", "")).lower() == "enabled":
            rep["update_available"].append(("bioc", r["name"] + " (retired upstream, still enabled: review it)"))
        else:
            rep["deleted"].append(("bioc", r["name"]))
            if not dry_run:
                x.delete_bioc(r["name"])

    if argToBoolean(params.get("sync_library", True)):
        # distinct names: XSIAM files the query of each correlation rule as a private library entry under the rule name
        lib = [{"xql_query_name": LIBRARY_PREFIX + tb_name(d["title"], d["uuid"], 72)[len(PREFIX):], "xql_query": d["query"]}
               for d in want if not missing_datasets(x, d["query"], ds_cache)]  # a query on a missing dataset is refused
        current = {}
        for q in x.library():
            name = q.get("xql_query_name") or q.get("name") or ""
            if name.startswith(LIBRARY_PREFIX):
                current[name] = q.get("xql_query") or q.get("query_text") or ""
        stale = sorted(set(current) - {q["xql_query_name"] for q in lib})
        # XSIAM validates every query on insert (about 2 s each): send only new or changed ones, in small batches
        todo = [q for q in lib if current.get(q["xql_query_name"]) != q["xql_query"]]
        rep["library"] = [f"{len(lib)} queries", f"{len(todo)} written"] + ([f"{len(stale)} removed"] if stale else [])
        if not dry_run:
            for i in range(0, len(todo), LIBRARY_BATCH):
                res = x.library_upsert(todo[i:i + LIBRARY_BATCH])
                rep["errors"] += [f"library: {e}" for e in ((res.get("reply") or {}).get("errors") or [])]
            if stale:
                x.library_delete(stale)
    rep["summary"] = [f"{len(want)} Threat Brief rules ({sum(d['kind'] == 'bioc' for d in want)} BIOC), daily rules of the last {days} days"]
    return rep


""" REVIEW """


def review(tb: TBClient, x: XClient, params: dict, days: int) -> dict:
    ctx = get_integration_context() or {}
    checked: dict = ctx.get("checked", {})
    noisy = arg_to_number(params.get("noisy_hits")) or 1000
    fp_rate = float(params.get("fp_rate") or 0.5)
    fp_min = arg_to_number(params.get("fp_min")) or 5
    auto_disable = argToBoolean(params.get("auto_disable_noisy", False))
    out: dict[str, list] = {k: [] for k in ("noisy", "false_positives", "broken", "not_applicable", "auto_disabled", "enabled", "info")}

    stats: dict[str, dict] = {}
    res = x.xql(f'dataset = alerts | filter alert_name ~= "^({re.escape(PREFIX)}|Threat Brief - )" '
                '| alter fp = if(resolution_status contains "FALSE_POSITIVE", 1, 0) '
                '| comp count() as hits, sum(fp) as fps by alert_name', days * 1440)
    for row in res["data"]:
        stats[row.get("alert_name")] = {"hits": int(row.get("hits") or 0), "fps": int(row.get("fps") or 0)}

    crs = [(r, m) for r in x.correlations() if (m := parse_marker(r.get("description")))]
    biocs = [(r, m) for r in x.biocs() if (m := parse_marker(r.get("comment")))]
    validations = 0
    for r, (uuid, sig, qh) in crs + biocs:
        is_bioc = "indicator" in r
        name = r.get("name")
        enabled = r.get("is_enabled") if not is_bioc else str(r.get("status", "")).lower() == "enabled"
        alert_name = r.get("alert_name") or name
        s = stats.get(alert_name, {"hits": 0, "fps": 0})
        if enabled:
            out["enabled"].append(f"{name}: {s['hits']} alerts, {s['fps']} false positives in {days} days")
        if s["hits"] >= noisy:
            out["noisy"].append(f"{name}: {s['hits']} alerts in {days} days")
        if s["fps"] >= fp_min and s["fps"] / max(1, s["hits"]) >= fp_rate:
            out["false_positives"].append(f"{name}: {s['fps']}/{s['hits']} closed as false positive")
            if enabled and auto_disable and not is_bioc:
                p = {k: r.get(k) for k in CR_FIELDS}
                p["is_enabled"] = False
                x.insert_correlations([p])
                out["auto_disabled"].append(name)
        q = r.get("xql_query") if not is_bioc else r.get("indicator")
        key = f"{uuid}:{h12(q if isinstance(q, str) else json.dumps(q))}"
        if checked.get(uuid) == key or validations >= 25 or not isinstance(q, str):
            continue
        validations += 1
        v = x.xql(q, 60, limit=1)
        err = str(v.get("error"))
        if v["status"] == "SUCCESS":
            checked[uuid] = key
        elif NOT_APPLICABLE.search(err):  # data source not collected on this tenant
            checked[uuid] = key
            out["not_applicable"].append(f"{name}: data source not present on this tenant")
        else:
            out["broken"].append(f"{name}: {err[:200]}")
    ctx["checked"] = checked
    set_integration_context(ctx)
    try:
        upstream = tb.rules(arg_to_number(params.get("daily_days")) or 30).get("dashboards_version")
    except Exception:  # noqa: BLE001
        upstream = None
    installed = params.get("dashboards_version") or DASHBOARDS_FILE_VERSION
    if upstream and upstream != installed:
        out["info"].append(f"New Threat Brief dashboards available ({upstream}, installed {installed}): run the installer "
                           "again and import the new dashboards file.")
    out["info"].append(f"{len(crs)} correlation rules and {len(biocs)} BIOCs from Threat Brief on the tenant; "
                       f"{validations} queries validated this run.")
    return out


""" ENRICHMENT """

LOOKUPS = {
    "remote_ip": ("iocs", "ip"), "dns_query_name": ("iocs", "domain"), "domain": ("iocs", "domain"),
    "file_sha256": ("iocs", "sha256"), "initiator_sha256": ("iocs", "sha256"), "cve": ("vulns", "cve_id"),
}


def enrich(x: XClient, hours: int) -> dict:
    ctx = get_integration_context() or {}
    done = set(ctx.get("enriched", []))
    res = x.xql(f'dataset = alerts | filter alert_name ~= "^({re.escape(PREFIX)}|Threat Brief - )" '
                '| fields alert_id, alert_name, remote_ip, dns_query_name, domain, file_sha256, initiator_sha256', hours * 60, 200)
    out = {"alerts": 0, "commented": 0}
    for a in res["data"]:
        aid = a.get("alert_id")
        if aid is None or str(aid) in done:
            continue
        out["alerts"] += 1
        notes = []
        for field, (stream, col) in LOOKUPS.items():
            v = a.get(field)
            if not v or not isinstance(v, str) or not re.fullmatch(r"[\w.:-]{3,200}", v):
                continue
            q = (f'dataset = threatbrief_{stream}_raw | dedup story_id by desc ingested_at | filter {col} = "{v}" '
                 '| fields action, confidence, tb_ioc_score, verdict_consensus, vt_malicious, wf_verdict, primary_source, tb_url, title, summary')
            r = x.xql(q, 400 * 1440, 1)
            if r["data"]:
                d = r["data"][0]
                notes.append(f"Threat Brief on {v}: action {d.get('action')}, score {d.get('tb_ioc_score')}, "
                             f"verdict {d.get('verdict_consensus')}, VT {d.get('vt_malicious')}, WildFire {d.get('wf_verdict')}, "
                             f"source {d.get('primary_source')}. {d.get('tb_url') or ''}")
        if notes and x.comment_alert(aid, " | ".join(notes)[:4000]):
            out["commented"] += 1
        done.add(str(aid))
    ctx["enriched"] = sorted(done)[-5000:]
    set_integration_context(ctx)
    return out


""" COMMANDS """


def md(title: str, rep: dict) -> str:
    lines = [f"### {title}"]
    for k, v in rep.items():
        if not v:
            continue
        lines.append(f"**{k.replace('_', ' ').capitalize()}** ({len(v)})")
        lines += [f"- {' / '.join(map(str, i)) if isinstance(i, (list, tuple)) else i}" for i in v[:60]]
        if len(v) > 60:
            lines.append(f"- ... {len(v) - 60} more")
    return "\n".join(lines)


def main() -> None:  # pragma: no cover
    params = demisto.params()
    args = demisto.args()
    cmd = demisto.command()
    verify, proxy = not argToBoolean(params.get("insecure", False)), argToBoolean(params.get("proxy", False))
    tb = TBClient(params.get("url") or "https://tlpclear.fr", (params.get("credentials") or {}).get("password", ""), verify, proxy)
    xc = params.get("xsiam_credentials") or {}
    x = XClient(params.get("xsiam_url") or "", xc.get("identifier", ""), xc.get("password", ""), verify, proxy)
    try:
        if cmd == "test-module":
            tb.schema()
            x.post("/public_api/v1/correlations/get", {"request_data": {"filters": [], "search_from": 0, "search_to": 1}})
            return_results("ok")
        elif cmd == "threatbrief-sync-detections":
            rep = sync(tb, x, params, argToBoolean(args.get("dry_run", False)))
            return_results(CommandResults(readable_output=md("Threat Brief detection sync", rep), outputs_prefix="ThreatBrief.Sync",
                                          outputs={k: len(v) for k, v in rep.items()}, ignore_auto_extract=True))
        elif cmd == "threatbrief-review-detections":
            rep = review(tb, x, params, arg_to_number(args.get("days")) or 7)
            return_results(CommandResults(readable_output=md("Threat Brief detection review", rep), outputs_prefix="ThreatBrief.Review",
                                          outputs={k: v for k, v in rep.items()}, ignore_auto_extract=True))
        elif cmd == "threatbrief-enrich-alerts":
            rep = enrich(x, arg_to_number(args.get("hours")) or 3)
            return_results(CommandResults(readable_output=f"Threat Brief enrichment: {rep}", outputs_prefix="ThreatBrief.Enrich", outputs=rep,
                                          ignore_auto_extract=True))
        else:
            raise NotImplementedError(cmd)
    except Exception as exc:  # noqa: BLE001
        return_error(f"Failed to execute {cmd}: {exc}")


if __name__ in ("__main__", "__builtin__", "builtins"):
    main()
