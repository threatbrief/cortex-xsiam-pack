import demistomock as demisto  # noqa: F401
from CommonServerPython import *  # noqa: F401

import hashlib
import json
import re
import time
from datetime import datetime, timedelta, timezone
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
YARA rules (on by default, like the XQL library): a YARA rule does nothing until an analyst selects it in a YARA scan, so
keeping them up to date activates nothing. A Threat Brief YARA rule carries tb = "<uuid>:<sig>" in its meta section.
"""

MARK_RE = re.compile(r"\[tb:([0-9a-f-]{36}):([0-9a-f]{12}):([0-9a-f]{12})\]")
PREFIX = "TB - "
LIBRARY_BATCH = 5
LIBRARY_PREFIX = "TB XQL - "
DATASET_RE = re.compile(r"\bdataset\s*(?:=\s*([\w.]+)|in\s*\(([^)]*)\))", re.I)
NOT_APPLICABLE = re.compile(r"unknown field|dataset[s]? not found|unknown dataset|does not exist", re.I)
LIBRARY_TAG = "ThreatBrief"
YARA_MARK_VALUE = re.compile(r'"([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}):([0-9a-f]{12})"')
YARA_META_ENTRY = re.compile(r'\s*([A-Za-z_]\w*)\s*=\s*("(?:[^"\\\n]|\\.)*"|true|false|-?\d+)')
YARA_RULE_RE = re.compile(r"(?m)(?:^|(?<=\}))[ \t]*((?:(?:private|global)[ \t]+)*rule[ \t]+([A-Za-z_]\w*))")
YARA_BATCH = 10
CR_FIELDS = ["rule_id", "name", "severity", "xql_query", "is_enabled", "description", "action", "dataset", "alert_name",
             "alert_category", "alert_type", "alert_description", "alert_domain", "alert_fields", "execution_mode",
             "search_window", "simple_schedule", "timezone", "crontab", "suppression_enabled", "suppression_duration",
             "suppression_fields", "user_defined_severity", "user_defined_category", "mitre_defs", "investigation_query_link",
             "drilldown_query_timeframe", "mapping_strategy", "lookup_mapping"]
CORE_RULES: list[dict] = json.loads(r'''[{"uuid":"43ec0294-4350-564f-98a7-2bfaf399882d","name":"TB - Core - Endpoint connection to a Threat Brief IP","severity":"SEV_040_HIGH","xql_query":"dataset = xdr_data | filter event_type = ENUM.NETWORK and action_remote_ip != null | fields _time, agent_id, agent_hostname, action_remote_ip, action_remote_port, actor_process_image_name, actor_process_image_path, actor_process_image_sha256, actor_process_command_line, actor_effective_username | join type = inner (dataset = threatbrief_iocs_raw | alter campaigns = json_extract_scalar_array(campaigns, \"$\") | dedup story_id by desc ingested_at | filter ioc_status = \"active\" and action in (\"block\", \"hunt\") and ip != null | fields ip, action, confidence, campaigns, tb_ioc_score, primary_source, tb_url) as tb tb.ip = action_remote_ip | comp count() as connections, min(_time) as first_time, max(_time) as last_time by agent_id, agent_hostname, action_remote_ip, actor_process_image_name, actor_process_image_path, actor_process_image_sha256, actor_effective_username, action, tb_ioc_score, primary_source, tb_url","description":"An endpoint opened a network connection to an IP address listed as active by Threat Brief (action block or hunt). Review the Threat Brief article before any automatic response. Threat Brief data is experimental CTI (TLP:CLEAR): validate before automatic response.","action":"ALERTS","dataset":"alerts","alert_name":"Threat Brief - Endpoint connection to a Threat Brief IP","alert_category":"INFILTRATION","alert_type":null,"alert_description":"An endpoint opened a network connection to an IP address listed as active by Threat Brief (action block or hunt). Review the Threat Brief article before any automatic response.","alert_domain":"DOMAIN_SECURITY","alert_fields":{"actor_process_image_name":"actor_process_image_name","actor_process_image_path":"actor_process_image_path","actor_process_command_line":null,"agent_device_domain":null,"actor_process_image_sha256":"actor_process_image_sha256","agent_hostname":"agent_hostname","action_local_ip":null,"action_remote_ip":"action_remote_ip","action_remote_port":null,"actor_effective_username":"actor_effective_username","agent_id":"agent_id"},"execution_mode":"SCHEDULED","search_window":"15 minutes","simple_schedule":null,"timezone":"UTC","crontab":"*/15 * * * *","suppression_enabled":true,"suppression_duration":"1 hours","suppression_fields":["agent_hostname","agent_id"],"user_defined_severity":null,"user_defined_category":null,"mitre_defs":{"TA0011 - Command and Control":["T1071 - Application Layer Protocol"]},"investigation_query_link":null,"drilldown_query_timeframe":"ALERT","mapping_strategy":"CUSTOM","lookup_mapping":null},{"uuid":"993f690d-b86d-5d7e-be90-4ef2fece5533","name":"TB - Core - DNS query for a Threat Brief domain","severity":"SEV_040_HIGH","xql_query":"dataset = xdr_data | filter dns_query_name != null | alter qname = lowercase(dns_query_name) | fields _time, agent_id, agent_hostname, qname, actor_process_image_name, actor_process_image_path, actor_effective_username | join type = inner (dataset = threatbrief_iocs_raw | alter campaigns = json_extract_scalar_array(campaigns, \"$\") | dedup story_id by desc ingested_at | filter ioc_status = \"active\" and action in (\"block\", \"hunt\") and domain != null | fields domain, action, confidence, campaigns, tb_ioc_score, primary_source, tb_url) as tb tb.domain = qname | comp count() as queries, min(_time) as first_time, max(_time) as last_time by agent_id, agent_hostname, qname, actor_process_image_name, actor_process_image_path, actor_effective_username, action, tb_ioc_score, primary_source, tb_url","description":"An endpoint resolved a domain listed as active by Threat Brief (action block or hunt). Review the Threat Brief article before any automatic response. Threat Brief data is experimental CTI (TLP:CLEAR): validate before automatic response.","action":"ALERTS","dataset":"alerts","alert_name":"Threat Brief - DNS query for a Threat Brief domain","alert_category":"INFILTRATION","alert_type":null,"alert_description":"An endpoint resolved a domain listed as active by Threat Brief (action block or hunt). Review the Threat Brief article before any automatic response.","alert_domain":"DOMAIN_SECURITY","alert_fields":{"actor_process_image_name":"actor_process_image_name","actor_process_image_path":"actor_process_image_path","actor_process_command_line":null,"agent_device_domain":null,"actor_process_image_sha256":null,"agent_hostname":"agent_hostname","action_local_ip":null,"action_remote_ip":null,"action_remote_port":null,"actor_effective_username":"actor_effective_username","agent_id":"agent_id","dns_query_name":"qname"},"execution_mode":"SCHEDULED","search_window":"15 minutes","simple_schedule":null,"timezone":"UTC","crontab":"*/15 * * * *","suppression_enabled":true,"suppression_duration":"1 hours","suppression_fields":["agent_hostname","agent_id"],"user_defined_severity":null,"user_defined_category":null,"mitre_defs":{"TA0011 - Command and Control":["T1071.004 - Application Layer Protocol: DNS"]},"investigation_query_link":null,"drilldown_query_timeframe":"ALERT","mapping_strategy":"CUSTOM","lookup_mapping":null},{"uuid":"4bc6d312-a6b7-5630-a2db-fcb75933cbb5","name":"TB - Core - Process with a Threat Brief file hash","severity":"SEV_040_HIGH","xql_query":"dataset = xdr_data | filter event_type = ENUM.PROCESS and action_process_image_sha256 != null | alter sha = lowercase(action_process_image_sha256) | fields _time, agent_id, agent_hostname, sha, action_process_image_name, action_process_image_path, action_process_image_command_line, actor_process_image_name, actor_effective_username | join type = inner (dataset = threatbrief_iocs_raw | alter malware = json_extract_scalar_array(malware, \"$\"), campaigns = json_extract_scalar_array(campaigns, \"$\") | dedup story_id by desc ingested_at | filter ioc_status = \"active\" and action in (\"block\", \"hunt\") and sha256 != null | fields sha256, action, campaigns, malware, tb_ioc_score, primary_source, tb_url) as tb tb.sha256 = sha | comp count() as executions, min(_time) as first_time, max(_time) as last_time by agent_id, agent_hostname, sha, action_process_image_name, action_process_image_path, actor_process_image_name, actor_effective_username, action, tb_ioc_score, primary_source, tb_url","description":"A process whose SHA-256 is listed as active by Threat Brief started on an endpoint. Threat Brief data is experimental CTI (TLP:CLEAR): validate before automatic response.","action":"ALERTS","dataset":"alerts","alert_name":"Threat Brief - Process with a Threat Brief file hash","alert_category":"DROPPER","alert_type":null,"alert_description":"A process whose SHA-256 is listed as active by Threat Brief started on an endpoint.","alert_domain":"DOMAIN_SECURITY","alert_fields":{"actor_process_image_name":"actor_process_image_name","actor_process_image_path":null,"actor_process_command_line":null,"agent_device_domain":null,"actor_process_image_sha256":null,"agent_hostname":"agent_hostname","action_local_ip":null,"action_remote_ip":null,"action_remote_port":null,"actor_effective_username":"actor_effective_username","agent_id":"agent_id","action_process_image_sha256":"sha","action_process_image_name":"action_process_image_name","action_process_image_path":"action_process_image_path"},"execution_mode":"SCHEDULED","search_window":"15 minutes","simple_schedule":null,"timezone":"UTC","crontab":"*/15 * * * *","suppression_enabled":true,"suppression_duration":"1 hours","suppression_fields":["agent_hostname","agent_id"],"user_defined_severity":null,"user_defined_category":null,"mitre_defs":{"TA0002 - Execution":["T1204 - User Execution"]},"investigation_query_link":null,"drilldown_query_timeframe":"ALERT","mapping_strategy":"CUSTOM","lookup_mapping":null},{"uuid":"96ccc169-6f31-5f03-a1cc-94c13d0bcd1b","name":"TB - Core - Reported software artifact installed (Cortex AES)","severity":"SEV_040_HIGH","xql_query":"dataset = koi_koi_raw | filter source_log_type = \"Audit\" and type = \"extensions\" and action in (\"installed\", \"updated\") | alter koi_join_key = lowercase(concat(coalesce(marketplace, platform), \":\", if(marketplace in (\"vsc\", \"cursor\"), object_name, object_id))) | join type = inner (dataset = threatbrief_artifacts_raw | dedup story_id by desc ingested_at | filter koi_join_key != null and aes_action = \"block\" | fields koi_join_key, artifact_version, artifact_status, incident_category, tb_url) as tb tb.koi_join_key = koi_join_key | filter artifact_version = null or artifact_version = item_version | comp count() as events, max(_time) as last_time by hostname, platform, marketplace, object_name, item_version, artifact_status, incident_category, tb_url","description":"Cortex AES sees, on an endpoint, a package, extension, MCP server or model reported as malicious or compromised by Threat Brief. Requires the Cortex AES (Koi) data source. Threat Brief data is experimental CTI (TLP:CLEAR): validate before automatic response.","action":"ALERTS","dataset":"alerts","alert_name":"Threat Brief - Reported software artifact installed (Cortex AES)","alert_category":"DROPPER","alert_type":null,"alert_description":"Cortex AES sees, on an endpoint, a package, extension, MCP server or model reported as malicious or compromised by Threat Brief. Requires the Cortex AES (Koi) data source.","alert_domain":"DOMAIN_SECURITY","alert_fields":{"actor_process_image_name":null,"actor_process_image_path":null,"actor_process_command_line":null,"agent_device_domain":null,"actor_process_image_sha256":null,"agent_hostname":"hostname","action_local_ip":null,"action_remote_ip":null,"action_remote_port":null,"actor_effective_username":null},"execution_mode":"SCHEDULED","search_window":"1 hours","simple_schedule":null,"timezone":"UTC","crontab":"0 * * * *","suppression_enabled":true,"suppression_duration":"1 hours","suppression_fields":["hostname"],"user_defined_severity":null,"user_defined_category":null,"mitre_defs":{"TA0001 - Initial Access":["T1195 - Supply Chain Compromise"]},"investigation_query_link":null,"drilldown_query_timeframe":"ALERT","mapping_strategy":"CUSTOM","lookup_mapping":null},{"uuid":"593eaa0b-179e-5dd5-9c96-6d8780fcecab","name":"TB - Core - Exploited CVE present on assets","severity":"SEV_030_MEDIUM","xql_query":"dataset = va_cves | filter affected_hosts_count > 0 | fields cve_id, name, severity, affected_hosts_count, affected_hosts, affected_products | join type = inner (dataset = threatbrief_vulns_raw | dedup story_id by desc ingested_at | filter exploitation_status = \"exploited\" or kev = true | fields cve_id as tb_cve, kev, kev_due_date, kev_overdue, epss_score, risk_score_tb, tb_url) as tb tb.tb_cve = cve_id | fields cve_id, name, severity, affected_hosts_count, affected_products, kev, kev_due_date, kev_overdue, epss_score, risk_score_tb, tb_url","description":"A CVE that Threat Brief reports as exploited (or listed in CISA KEV) affects assets in the vulnerability assessment data of the tenant. Threat Brief data is experimental CTI (TLP:CLEAR): validate before automatic response.","action":"ALERTS","dataset":"alerts","alert_name":"Threat Brief - Exploited CVE present on assets","alert_category":"OTHER","alert_type":null,"alert_description":"A CVE that Threat Brief reports as exploited (or listed in CISA KEV) affects assets in the vulnerability assessment data of the tenant.","alert_domain":"DOMAIN_SECURITY","alert_fields":{"actor_process_image_name":null,"actor_process_image_path":null,"actor_process_command_line":null,"agent_device_domain":null,"actor_process_image_sha256":null,"agent_hostname":null,"action_local_ip":null,"action_remote_ip":null,"action_remote_port":null,"actor_effective_username":null},"execution_mode":"SCHEDULED","search_window":"1 days","simple_schedule":null,"timezone":"UTC","crontab":"15 9 * * *","suppression_enabled":true,"suppression_duration":"1 hours","suppression_fields":["cve_id"],"user_defined_severity":null,"user_defined_category":null,"mitre_defs":{"TA0001 - Initial Access":["T1190 - Exploit Public-Facing Application"]},"investigation_query_link":null,"drilldown_query_timeframe":"ALERT","mapping_strategy":"CUSTOM","lookup_mapping":null}]''')
DASHBOARDS_FILE_VERSION = "1.3.0"
PACK_VERSION = "1.3.0"  # currentVersion of pack_metadata.json (a test checks it)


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
                         headers={"Authorization": f"Bearer {key}", "Accept": "application/json",
                                  "User-Agent": f"ThreatBrief-Pack/{PACK_VERSION} (DetectionManager)"})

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

    def yara_rules(self) -> list[dict]:
        out, start = [], 0
        while start < 5000:
            r = self.post("/public_api/v1/yara/get", {"request_data": {"search_from": start, "search_to": start + 100}})
            objs = (r.get("reply") or r).get("data") or []
            out += objs
            if len(objs) < 100:
                break
            start += 100
        return out

    def yara_insert(self, contents: list[str]) -> dict:
        """Returns {added: [names], dropped: [names], error: str}. A duplicate name fails the whole call."""
        r = self._http_request("POST", "/public_api/v1/yara/insert", ok_codes=(200, 400, 500, 599), resp_type="response",
                               json_data={"request_data": {"rules": [{"rule_content": c} for c in contents]}})
        try:
            reply = (r.json() or {}).get("reply") or {}
        except ValueError:
            reply = {}
        if r.status_code != 200:
            return {"added": [], "dropped": [], "error": str(reply.get("err_extra") or reply.get("err_msg") or r.text[:200])}
        return {"added": reply.get("added_rules") or [], "dropped": reply.get("dropped_rules") or [], "error": ""}

    def yara_delete(self, rule_ids: list[str]) -> dict:
        r = self.post("/public_api/v1/yara/delete", {"request_data": {"rule_ids": rule_ids}})
        return r.get("reply") or r

    def _action(self, path: str, data: dict) -> dict:
        """Calls a response action and returns {action_id, error}: the tenant answers a refusal with a JSON reply and a
        4xx or 5xx status, which is reported in words instead of raised."""
        r = self._http_request("POST", path, ok_codes=(200, 400, 402, 403, 404, 500, 599), resp_type="response",
                               json_data={"request_data": data})
        try:
            reply = (r.json() or {}).get("reply") or {}
        except ValueError:
            reply = {}
        if r.status_code == 200 and isinstance(reply, dict) and reply.get("action_id"):
            return {"action_id": reply["action_id"], "error": ""}
        if r.status_code == 402:
            return {"action_id": None, "error": "the tenant has no license with endpoints, or YARA rules and scans are not enabled"}
        if r.status_code == 403:
            return {"action_id": None, "error": "the Cortex XSIAM API key of this instance cannot run response actions: "
                                                "its role needs Response > Action Center > View/Edit"}
        detail = reply.get("err_extra") or reply.get("err_msg") if isinstance(reply, dict) else ""
        return {"action_id": None, "error": str(detail or r.text[:200] or f"HTTP {r.status_code}")}

    def yara_scan_start(self, name: str, rule_ids: list[str], endpoint_ids: list[str], scope_type: str, paths: list[str]) -> dict:
        data: dict = {"scan_name": name, "rule_ids": rule_ids, "endpoint_ids": endpoint_ids}
        if scope_type:
            data.update(scope_type=scope_type, scope_content=paths)
        return self._action("/public_api/v1/endpoints/start_yara_scan/", data)

    def yara_scan_abort(self, action_id: int) -> dict:
        return self._action("/public_api/v1/endpoints/abort_yara_scan/", {"action_id": action_id})

    def endpoints(self, field: str, values: list[str]) -> list[dict]:
        """Endpoints matching a list of IDs (endpoint_id_list) or of host names (hostname), 100 values per call."""
        out = []
        for i in range(0, len(values), 100):
            r = self.post("/public_api/v1/endpoints/get_endpoint/", {"request_data": {
                "filters": [{"field": field, "operator": "in", "value": values[i:i + 100]}], "search_from": 0, "search_to": 100}})
            reply = r.get("reply") or {}
            out += (reply.get("endpoints") if isinstance(reply, dict) else reply) or []
        return out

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


""" YARA """


def yara_tokens(text: str) -> list[tuple[str, str]]:
    """[(kind, chunk)], kind in code, str, re, comment. Quoted strings and regular expressions are kept whole: what they
    hold is never taken for a comment, a rule declaration or a marker, and their spaces are part of the detection."""
    out, buf, i, n, last, tail = [], [], 0, len(text), "", ""

    def flush() -> None:
        if buf:
            out.append(("code", "".join(buf)))
            buf.clear()

    while i < n:
        c, two = text[i], text[i:i + 2]
        if c == '"':
            j = i + 1
            while j < n and text[j] not in '"\n':
                j += 2 if text[j] == "\\" else 1
            flush()
            out.append(("str", text[i:j + 1]))
            i, last, tail = j + 1, '"', ""
        elif two == "//":
            j = text.find("\n", i)
            j = n if j < 0 else j
            flush()
            out.append(("comment", text[i:j]))
            i = j
        elif two == "/*":
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            flush()
            out.append(("comment", text[i:j]))
            i = j
        elif c == "/" and (last == "=" or tail.endswith("matches")):  # regular expression literal
            j = i + 1
            while j < n and text[j] not in "/\n":
                j += 2 if text[j] == "\\" else 1
            flush()
            out.append(("re", text[i:j + 1]))
            i, last, tail = j + 1, "/", ""
        else:
            buf.append(c)
            if not c.isspace():
                last, tail = c, (tail + c)[-7:]
            i += 1
    flush()
    return out


def yara_strip(text: str) -> str:
    """Rule text without its comments."""
    return "".join(chunk for kind, chunk in yara_tokens(text) if kind != "comment")


def yara_owner(rule_text: str) -> tuple[str, str, int, int] | None:
    """(uuid, signature, start, end) of the tb entry of the meta section of a rule, positions in the text without
    comments. None for any rule that is not a Threat Brief rule: the same text in a comment, in a string, under
    another key or outside the meta section does not make a rule ours."""
    clean = yara_strip(rule_text)
    brace = clean.find("{")
    head = re.match(r"\s*meta\s*:", clean[brace + 1:]) if brace >= 0 else None
    if not head:
        return None
    pos = brace + 1 + head.end()
    while True:
        entry = YARA_META_ENTRY.match(clean, pos)
        if not entry:
            return None
        value = YARA_MARK_VALUE.fullmatch(entry.group(2))
        if entry.group(1) == "tb" and value:
            return value.group(1), value.group(2), entry.start(), entry.end()
        pos = entry.end()


def yara_canon(rule_text: str) -> str:
    """Stable form of one rule. XSIAM rewrites the layout and drops comments and imports when it stores a rule: spaces
    are ignored outside quoted strings and regular expressions, where they are part of what the rule matches."""
    clean, own = yara_strip(rule_text), yara_owner(rule_text)
    if own:
        clean = clean[:own[2]] + clean[own[3]:]
    clean = re.sub(r'(?m)^[ \t]*import[ \t]+"\w+"[ \t]*$', "", clean)
    return "".join(chunk if kind != "code" else re.sub(r"\s+", "", chunk) for kind, chunk in yara_tokens(clean))


def yara_split(content: str) -> tuple[str, list[tuple[str, str]]]:
    """(imports, [(rule name, rule text)]) of a YARA source holding one or several rules."""
    tokens = [t for t in yara_tokens(content) if t[0] != "comment"]
    clean = "".join(chunk for _, chunk in tokens)
    mask = "".join(chunk if kind == "code" else "x" * len(chunk) for kind, chunk in tokens)  # same length, literals hidden
    imports = "\n".join(dict.fromkeys(clean[m.start():m.end()].strip() for m in re.finditer(r"(?m)^[ \t]*import[ \t]+x+", mask)))
    starts = [(m.start(1), m.group(2)) for m in YARA_RULE_RE.finditer(mask)]
    rules = []
    for k, (pos, name) in enumerate(starts):
        end = starts[k + 1][0] if k + 1 < len(starts) else len(clean)
        rules.append((name, clean[pos:end].strip()))
    return imports, rules


def yara_mark(rule_text: str, uuid: str) -> tuple[str, str]:
    """(rule text carrying the ownership marker in its meta section, signature)."""
    def with_marker(sig: str) -> str:
        line = f'tb = "{uuid}:{sig}"'
        brace = rule_text.find("{")
        if brace < 0:
            return rule_text
        m = re.match(r"\s*meta\s*:", rule_text[brace + 1:])  # meta, when present, opens the rule body
        if m:
            at = brace + 1 + m.end()
            return rule_text[:at] + f"\n        {line}\n       " + rule_text[at:]
        return rule_text[:brace + 1] + f"\n    meta:\n        {line}\n   " + rule_text[brace + 1:]
    sig = h12(yara_canon(with_marker("0" * 12)))
    return with_marker(sig), sig


def desired_yara(tb: dict) -> dict[str, dict]:
    """name -> {uuid, sig, text, imports, title}: every Threat Brief YARA rule the tenant should hold."""
    out: dict[str, dict] = {}
    for r in tb.get("yara") or []:
        imports, rules = yara_split(r.get("content") or "")
        for name, text in rules:
            marked, sig = yara_mark(text, r["uuid"])
            if yara_owner(marked):
                out[name] = {"name": name, "uuid": r["uuid"], "sig": sig, "text": marked, "imports": imports,
                             "title": r.get("title") or name}
    return out


def sync_yara(tb: dict, x, rep: dict, dry_run: bool) -> None:
    """Creates, replaces and removes the Threat Brief YARA rules. Rules edited on the tenant or without the marker are kept."""
    if not isinstance(tb.get("yara"), list):  # a Threat Brief service that does not publish YARA rules: nothing is retired
        rep["yara"] = ["YARA rules are not published by this Threat Brief service yet"]
        return
    want = desired_yara(tb)
    have = {r.get("name"): r for r in x.yara_rules() if r.get("name")}
    todo, stale = [], []
    for name, d in want.items():
        cur = have.get(name)
        if not cur:
            rep["created"].append(("yara", name))
            todo.append(d)
            continue
        own = yara_owner(cur.get("rule_content") or "")
        if not own:
            rep["errors"].append(f"yara {name}: a rule with this name already exists on the tenant and is not a Threat Brief rule")
        elif h12(yara_canon(cur.get("rule_content") or "")) != own[1]:
            rep["modified_locally"].append(("yara", name))
        elif own[1] != d["sig"]:
            rep["updated"].append(("yara", name))
            stale.append(cur)
            todo.append(dict(d, previous=cur.get("rule_content") or ""))
    for name, cur in have.items():
        own = yara_owner(cur.get("rule_content") or "")
        if not own or name in want:
            continue
        if h12(yara_canon(cur.get("rule_content") or "")) != own[1]:  # edited by an analyst: theirs now
            rep["modified_locally"].append(("yara", name + " (retired upstream)"))
        else:
            rep["deleted"].append(("yara", name))
            stale.append(cur)
    rep["yara"] = [f"{len(want)} Threat Brief YARA rules", f"{len(todo)} to write", f"{len(stale)} to remove"]
    if dry_run:
        return
    if stale:
        res = x.yara_delete([c["id"] for c in stale])
        rep["errors"] += [f"yara: rule {i} could not be deleted" for i in (res.get("failed_deletions") or [])]

    def send(batch: list[dict]) -> None:
        imports = "\n".join(dict.fromkeys(line for d in batch for line in d["imports"].split("\n") if line))
        res = x.yara_insert([(imports + "\n\n" if imports else "") + "\n\n".join(d["text"] for d in batch)])
        if (res["error"] or res["dropped"]) and len(batch) > 1:  # one bad rule must not block the others
            done = set(res["added"])
            for d in batch:
                if d["name"] not in done:
                    send([d])
            return
        if res["error"]:
            rep["errors"].append(f"yara {batch[0]['name']}: {res['error']}")
        rep["errors"] += [f"yara {n}: refused by the tenant (validation)" for n in res["dropped"]]
        if len(batch) == 1 and batch[0].get("previous") and (res["error"] or res["dropped"]):
            # the new version was refused after the old one was deleted: put the old one back, it will be tried again
            back = x.yara_insert([(imports + "\n\n" if imports else "") + batch[0]["previous"]])
            rep["errors"].append("yara: the previous version was restored" if not (back["error"] or back["dropped"])
                                 else "yara: the previous version could not be restored")

    for i in range(0, len(todo), YARA_BATCH):
        send(todo[i:i + YARA_BATCH])


""" SYNC """


YARA_SCAN_RULES = 500  # limits of one scan, set by the platform
YARA_SCAN_ENDPOINTS = 2000
YARA_SCAN_PATHS = 50
YARA_SCAN_CONFIRM = 100  # above this number of endpoints the analyst confirms
YARA_SCAN_AGENT = (9, 4)
YARA_NAME_DATE = re.compile(r"^TB_(\d{4})(\d{2})(\d{2})_")


def yara_scan_rules(have: list[dict], names: list[str], days: int | None, today: datetime) -> tuple[list[dict], list[str]]:
    """Threat Brief rules of the tenant picked for a scan, and the requested names that match none. Only rules that carry
    the Threat Brief marker are ever picked. A name matches a rule exactly or as a part of its name, whatever the case;
    days keeps the rules dated (TB_YYYYMMDD_ in the name) within the last N days."""
    owned = sorted((r for r in have if r.get("id") and r.get("name") and yara_owner(r.get("rule_content") or "")),
                   key=lambda r: r["name"], reverse=True)
    if days is not None:
        floor = (today - timedelta(days=days)).strftime("%Y%m%d")
        owned = [r for r in owned if (m := YARA_NAME_DATE.match(r["name"])) and "".join(m.groups()) >= floor]
    if not names:
        return owned, []
    picked, unknown = [], []
    for n in names:
        low = n.lower()
        hit = [r for r in owned if r["name"].lower() == low] or [r for r in owned if low in r["name"].lower()]
        if not hit:
            unknown.append(n)
        picked += [r for r in hit if r not in picked]
    return picked, unknown


def yara_scan_targets(x, endpoint_ids: list[str], hostnames: list[str]) -> tuple[list[dict], list[str]]:
    """Endpoints that can run a YARA scan (Windows, agent 9.4 or later, connected) and the reason each other one is left out."""
    found: dict[str, dict] = {}
    skipped = []
    for field, values in (("endpoint_id_list", endpoint_ids), ("hostname", hostnames)):
        if not values:
            continue
        got = x.endpoints(field, values)
        key = "endpoint_id" if field == "endpoint_id_list" else "endpoint_name"
        seen = {str(e.get(key) or "").lower() for e in got}
        skipped += [f"{v}: no such endpoint" for v in values if v.lower() not in seen]
        found.update({e["endpoint_id"]: e for e in got if e.get("endpoint_id")})
    ok = []
    for e in found.values():
        name = e.get("endpoint_name") or e["endpoint_id"]
        version = tuple(int(n) for n in re.findall(r"\d+", str(e.get("endpoint_version") or ""))[:2])
        if "WINDOWS" not in str(e.get("os_type") or "").upper():
            skipped.append(f"{name}: not a Windows endpoint")
        elif version < YARA_SCAN_AGENT:
            skipped.append(f"{name}: agent {e.get('endpoint_version') or 'unknown'}, YARA scans need 9.4 or later")
        elif str(e.get("endpoint_status") or "").upper() != "CONNECTED":
            skipped.append(f"{name}: {str(e.get('endpoint_status') or 'unknown status').lower()}")
        else:
            ok.append(e)
    return sorted(ok, key=lambda e: str(e.get("endpoint_name") or "")), list(dict.fromkeys(skipped))


def yara_scan(x, args: dict, today: datetime) -> dict:
    """Starts one YARA scan with Threat Brief rules on the endpoints the analyst names. Never called by a job or a playbook
    of the pack: a scan reads the disks of the endpoints, it is an analyst's decision."""
    endpoint_ids, hostnames = argToList(args.get("endpoint_ids")), argToList(args.get("hostnames"))
    if not endpoint_ids and not hostnames:
        raise DemistoException("Name the endpoints to scan: endpoint_ids or hostnames.")
    scope_type, paths = str(args.get("scope_type") or "").lower(), argToList(args.get("scope_paths"))
    full = argToBoolean(args.get("full_scan") or False)
    if scope_type not in ("", "include", "exclude"):
        raise DemistoException("scope_type is include or exclude.")
    if bool(scope_type) != bool(paths):
        raise DemistoException("scope_type and scope_paths go together.")
    if not scope_type and not full:
        raise DemistoException("Give the folders to scan (scope_type=include scope_paths=C:\\Users), or full_scan=true to scan "
                               "the whole file system of each endpoint.")
    if scope_type and full:
        raise DemistoException("full_scan=true scans everything: remove scope_type and scope_paths, or remove full_scan.")
    if len(paths) > YARA_SCAN_PATHS:
        raise DemistoException(f"A scan takes {YARA_SCAN_PATHS} paths at most.")
    if any("/" in p for p in paths):
        raise DemistoException("Paths use the Windows format with backslashes, for example C:\\Users or %WINDIR%\\System32.")
    days = arg_to_number(args.get("days"))
    rules, unknown = yara_scan_rules(x.yara_rules(), argToList(args.get("rules")), days, today)
    if unknown:
        raise DemistoException(f"No Threat Brief YARA rule matches: {', '.join(unknown)}. Nothing was started.")
    if not rules:
        raise DemistoException("No Threat Brief YARA rule matches this selection on the tenant. Run threatbrief-sync-detections "
                               "first, or widen days.")
    if len(rules) > YARA_SCAN_RULES:
        raise DemistoException(f"{len(rules)} rules selected, a scan takes {YARA_SCAN_RULES} at most: narrow with days or rules.")
    targets, skipped = yara_scan_targets(x, endpoint_ids, hostnames)
    if not targets:
        raise DemistoException("No endpoint can run this scan. " + "; ".join(skipped[:20]))
    if len(targets) > YARA_SCAN_ENDPOINTS:
        raise DemistoException(f"{len(targets)} endpoints, a scan takes {YARA_SCAN_ENDPOINTS} at most.")
    if len(targets) > YARA_SCAN_CONFIRM and not argToBoolean(args.get("confirm") or False):
        raise DemistoException(f"{len(targets)} endpoints would be scanned: add confirm=true to start a scan on more than "
                               f"{YARA_SCAN_CONFIRM} endpoints.")
    name = (str(args.get("scan_name") or "").strip() or f"Threat Brief {today.strftime('%Y-%m-%d %H:%M')} UTC")[:100]
    dry = argToBoolean(args.get("dry_run") or False)
    out = {"ScanName": name, "ActionID": None, "DryRun": dry, "RuleCount": len(rules), "Rules": [r["name"] for r in rules],
           "EndpointCount": len(targets), "Endpoints": [e.get("endpoint_name") or e["endpoint_id"] for e in targets],
           "Skipped": skipped, "ScopeType": scope_type or "full", "ScopePaths": paths}
    if dry:
        return out
    res = x.yara_scan_start(name, [r["id"] for r in rules], [e["endpoint_id"] for e in targets], scope_type, paths)
    if not res["action_id"]:
        raise DemistoException(f"The tenant refused the scan: {res['error']}")
    out["ActionID"] = res["action_id"]
    return out


def yara_scan_md(out: dict) -> str:
    scope = "the whole file system" if out["ScopeType"] == "full" else f"{out['ScopeType']} {', '.join(out['ScopePaths'])}"
    head = "Threat Brief YARA scan, dry run (nothing started)" if out["DryRun"] else f"Threat Brief YARA scan started, action {out['ActionID']}"
    count = lambda n, word: f"{n} {word}" + ("" if n == 1 else "s")  # noqa: E731
    lines = [f"### {head}", f"**{out['ScanName']}**: {count(out['RuleCount'], 'rule')} on {count(out['EndpointCount'], 'endpoint')}, scope: {scope}."]
    lines.append("**Endpoints:** " + ", ".join(out["Endpoints"][:30]) + (f" and {out['EndpointCount'] - 30} more" if out["EndpointCount"] > 30 else ""))
    lines.append("**Rules:** " + ", ".join(out["Rules"][:30]) + (f" and {out['RuleCount'] - 30} more" if out["RuleCount"] > 30 else ""))
    if out["Skipped"]:
        lines.append(f"**Left out** ({len(out['Skipped'])}): " + "; ".join(out["Skipped"][:30]))
    if not out["DryRun"]:
        lines.append("Follow the scan in the Action Center, read the matches in the dataset xdr_yara_scan_data, stop it with "
                     f"`!threatbrief-yara-scan-abort action_id={out['ActionID']}`.")
    return "\n".join(lines)


def sync(tb: TBClient, x: XClient, params: dict, dry_run: bool) -> dict:
    days = arg_to_number(params.get("daily_days")) or 30
    payload = tb.rules(days)
    want = desired(payload)
    use_bioc = argToBoolean(params.get("sync_bioc", True))
    # a component left out at installation: its rules are neither created, updated nor removed. Absent setting = on.
    use_cr = str(params.get("sync_correlations", "true")).lower() not in ("false", "no", "0")
    if not use_bioc:
        for d in want:
            d["kind"] = "correlation" if d["kind"] == "bioc" else d["kind"]
    rep: dict[str, list] = {k: [] for k in ("created", "updated", "deleted", "disabled_retired", "update_available",
                                             "modified_locally", "waiting_for_data_source", "errors", "not_applicable",
                                             "fallback_to_correlation", "mitre_updated", "mitre_pending")}
    ds_cache: dict[str, bool] = {}

    have_cr = {m[0]: (r, m) for r in x.correlations() if (m := parse_marker(r.get("description")))} if use_cr else {}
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
            if not use_cr:
                continue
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
            if _errors(res) and not use_cr:
                rep["created"].remove(("bioc", d["name"])) if ("bioc", d["name"]) in rep["created"] else None
                rep["not_applicable"].append(f"{d['name']}: not accepted as a BIOC, and correlation rules are turned off on this instance")
            elif _errors(res):  # query not accepted as a BIOC: same rule as a disabled correlation rule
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
    if str(params.get("sync_yara", "true")).lower() not in ("false", "no", "0"):  # on unless turned off, like the XQL library
        try:  # undocumented API: a failure here must never block the rest of the sync
            sync_yara(payload, x, rep, dry_run)
        except Exception as exc:  # noqa: BLE001
            if re.search(r"\[(401|403)\]|forbidden|unauthori[sz]ed|permission", str(exc), re.I):
                # a key limited to the detection rules: not an error of the sync, the rest went through
                rep["yara"] = ["not synchronised: the Cortex XSIAM key of this instance is not allowed to manage YARA rules "
                               "(add YARA rules to its role, or turn the parameter off)"]
            else:
                rep["errors"].append(f"yara: sync skipped ({str(exc)[:300]})")
    notice = pack_notice(payload)
    if notice:
        if notice[0] == "error":
            rep["errors"].append(notice[1])
        else:
            rep["pack_update"] = [notice[1]]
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
        payload = tb.rules(arg_to_number(params.get("daily_days")) or 30)
    except Exception:  # noqa: BLE001
        payload = {}
    upstream = payload.get("dashboards_version")
    notice = pack_notice(payload)
    if notice:
        out["broken" if notice[0] == "error" else "info"].append(notice[1])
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


def _ver(v) -> tuple:
    m = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)", str(v or "").strip())
    return tuple(int(x) for x in m.groups()) if m else ()


def pack_notice(payload: dict) -> tuple[str, str] | None:
    """(level, message) when Threat Brief publishes a newer pack ("info") or no longer supports this one ("error").
    The pack is never updated from here: an administrator runs the installer."""
    mine, latest, minimum = _ver(PACK_VERSION), _ver(payload.get("pack_version")), _ver(payload.get("pack_min_version"))
    how = ("download the installer from your Threat Brief account page and run it: it updates the pack and keeps your settings, "
           f"keys, jobs and rules. Release notes: {payload.get('pack_url') or 'https://tlpclear.fr'}")
    if minimum and mine < minimum:
        return "error", (f"This Threat Brief pack ({PACK_VERSION}) is no longer supported (minimum {payload['pack_min_version']}): "
                         f"update it, {how}")
    if latest and mine < latest:
        return "info", f"New Threat Brief pack available ({payload['pack_version']}, installed {PACK_VERSION}): {how}"
    return None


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
        elif cmd == "threatbrief-yara-scan":
            out = yara_scan(x, args, datetime.now(timezone.utc))
            return_results(CommandResults(readable_output=yara_scan_md(out), outputs_prefix="ThreatBrief.YaraScan", outputs=out,
                                          ignore_auto_extract=True))
        elif cmd == "threatbrief-yara-scan-abort":
            action_id = arg_to_number(args.get("action_id"), required=True)
            res = x.yara_scan_abort(action_id)
            if not res["action_id"]:
                raise DemistoException(f"The tenant refused to stop the scan: {res['error']}")
            return_results(CommandResults(
                readable_output=f"Threat Brief YARA scan {action_id}: stop requested (abort action {res['action_id']}). Endpoints "
                                "that already finished keep their results.",
                outputs_prefix="ThreatBrief.YaraScanAbort", outputs={"ActionID": action_id, "AbortActionID": res["action_id"]},
                ignore_auto_extract=True))
        else:
            raise NotImplementedError(cmd)
    except Exception as exc:  # noqa: BLE001
        return_error(f"Failed to execute {cmd}: {exc}")


if __name__ in ("__main__", "__builtin__", "builtins"):
    main()
