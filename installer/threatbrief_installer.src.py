#!/usr/bin/env python3
"""Threat Brief installer for Cortex XSIAM.

Run it with `python3 threatbrief_installer.py` (Python 3.9 or later, standard library only). It starts a small web
assistant on 127.0.0.1, opens it in your browser and guides you through the installation, step by step:

  1. connection to the tenant and permission checks (Cortex XSIAM API key);
  2. Threat Brief key, obtained by signing in with GitHub on tlpclear.fr (device code, no copy-paste);
  3. content pack upload (integrations and playbooks) and playbook adoption;
  4. creation of the four integration instances (collector, TIM feed, reputation, Detection Manager), already
     configured, and tlpclear.fr added to the indicator exclusion list;
  5. first data collection, checked in the five datasets;
  6. dashboards: the only manual step, guided;
  7. jobs (daily sync, weekly review, hourly enrichment) and first synchronisation of the detection rules.

Nothing is ever enabled: every detection rule is created disabled. The keys stay in memory on this computer and are
only sent to your tenant and to tlpclear.fr.

Update: run a newer installer on a tenant where Threat Brief is already installed. It replaces the pack and keeps what
is yours: the settings and keys of the four instances, the jobs and their schedule, your rules. Step 2 is then optional.
"""
from __future__ import annotations

import base64
import datetime as dt
import http.server
import io
import json
import os
import re
import secrets
import socket
import ssl
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import webbrowser

VERSION = "__VERSION__"
DASHBOARDS_VERSION = "__DASHBOARDS_VERSION__"
TB_URL = os.environ.get("THREATBRIEF_URL", "https://tlpclear.fr").rstrip("/")
PACK_ZIP_B64 = "__PACK_ZIP_B64__"
DASHBOARDS_B64 = "__DASHBOARDS_B64__"
DATASETS = ["news", "vulns", "iocs", "artifacts", "detections"]
PLAYBOOKS = ["Threat Brief - Detection Sync", "Threat Brief - Detection Review", "Threat Brief - Alert Enrichment"]
JOBS = [
    ("Threat Brief - Detection Sync", "Threat Brief - Detection Sync", "30 6 * * *",
     "Daily: creates or updates the Threat Brief detection rules, always disabled."),
    ("Threat Brief - Detection Review", "Threat Brief - Detection Review", "0 7 * * 1",
     "Weekly: quality review of the Threat Brief detection rules."),
    ("Threat Brief - Alert Enrichment", "Threat Brief - Alert Enrichment", "15 * * * *",
     "Hourly: Threat Brief context added to Threat Brief alerts."),
]
INSTANCES = {
    "ThreatBriefEventCollector": "Threat Brief Event Collector",
    "Threat Brief Feed": "Threat Brief Feed",
    "ThreatBriefDetectionManager": "Threat Brief Detection Manager",
    "ThreatBriefReputation": "Threat Brief Reputation",
}

# ------------------------------------------------------------------ HTTP


def _ssl_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    try:  # python.org builds on macOS ship without system certificates; certifi fixes it when available
        import certifi  # type: ignore
        ctx.load_verify_locations(certifi.where())
    except Exception:  # noqa: BLE001
        pass
    return ctx


SSL = _ssl_context()


class HTTPError(Exception):
    def __init__(self, status: int, body: str):
        super().__init__(f"HTTP {status}: {body[:300]}")
        self.status, self.body = status, body


def request(method: str, url: str, headers: dict | None = None, body=None, timeout: int = 120, raw: bytes | None = None):
    data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
    h = {"Accept": "application/json", "User-Agent": f"ThreatBrief-Installer/{VERSION}"}
    if body is not None and raw is None:
        h["Content-Type"] = "application/json"
    h.update(headers or {})
    req = urllib.request.Request(url, data=data, headers=h, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=SSL) as r:
            text = r.read().decode("utf-8", "replace")
            return r.status, (json.loads(text) if text.strip()[:1] in ("{", "[") else text)
    except urllib.error.HTTPError as e:
        text = e.read().decode("utf-8", "replace")
        try:
            return e.code, json.loads(text)
        except ValueError:
            return e.code, text
    except ssl.SSLCertVerificationError as e:
        raise RuntimeError("TLS certificate check failed. On macOS, run 'Install Certificates.command' from your Python "
                           f"folder (or 'pip install certifi'), then start the installer again. ({e})") from e


def multipart(fields: dict, files: dict) -> tuple[bytes, str]:
    boundary = "----tb" + secrets.token_hex(12)
    out = io.BytesIO()
    for k, v in fields.items():
        out.write(f"--{boundary}\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n".encode())
    for k, (fname, content, ctype) in files.items():
        out.write(f"--{boundary}\r\nContent-Disposition: form-data; name=\"{k}\"; filename=\"{fname}\"\r\n"
                  f"Content-Type: {ctype}\r\n\r\n".encode())
        out.write(content)
        out.write(b"\r\n")
    out.write(f"--{boundary}--\r\n".encode())
    return out.getvalue(), f"multipart/form-data; boundary={boundary}"


# ------------------------------------------------------------------ tenant


class Tenant:
    def __init__(self, url: str, key_id: str, key: str):
        url = url.strip().rstrip("/")
        if not url.startswith("https://"):
            url = "https://" + url.split("://", 1)[-1]
        host = urllib.parse.urlparse(url).hostname or ""
        if not host.startswith("api-"):
            host = "api-" + host
        self.api = f"https://{host}"
        self.ui = f"https://{host[4:]}"
        self.key_id, self.key = str(key_id).strip(), key.strip()

    @property
    def headers(self) -> dict:
        return {"Authorization": self.key, "x-xdr-auth-id": self.key_id}

    def call(self, method: str, path: str, body=None, timeout: int = 120):
        return request(method, self.api + path, self.headers, body, timeout)

    def ok(self, method: str, path: str, body=None, timeout: int = 120):
        status, data = self.call(method, path, body, timeout)
        if status not in (200, 201, 202, 207):
            raise HTTPError(status, json.dumps(data) if not isinstance(data, str) else data)
        return data

    def xql(self, query: str, minutes: int) -> dict:
        status, r = self.call("POST", "/public_api/v1/xql/start_xql_query",
                              {"request_data": {"query": query, "timeframe": {"relativeTime": minutes * 60000}}})
        if status != 200:
            return {"status": "FAIL", "error": str(r)[:300], "data": []}
        qid = r.get("reply")
        for _ in range(60):
            res = self.ok("POST", "/public_api/v1/xql/get_query_results",
                          {"request_data": {"query_id": qid, "pending_flag": True, "limit": 100}})
            rep = res.get("reply") or {}
            if rep.get("status") != "PENDING":
                return {"status": rep.get("status"), "error": rep.get("error"),
                        "data": (rep.get("results") or {}).get("data") or []}
            time.sleep(2)
        return {"status": "TIMEOUT", "error": None, "data": []}


# ------------------------------------------------------------------ state

STATE: dict = {"tenant": None, "tbk": None, "login": None, "owner": None, "device": None, "log": [], "done": set(),
               "job_ids": {}, "sync_report": None}
LOCK = threading.Lock()


def log(msg: str) -> None:
    line = f"{dt.datetime.now().strftime('%H:%M:%S')}  {msg}"
    for secret in (STATE.get("tbk"), getattr(STATE.get("tenant"), "key", None)):
        if secret:
            line = line.replace(secret, secret[:6] + "…")
    STATE["log"].append(line)
    print(line, flush=True)


def ver(v) -> tuple:
    m = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)", str(v or "").strip())
    return tuple(int(x) for x in m.groups()) if m else ()


def installed_state(t: Tenant) -> dict:
    """What Threat Brief already has on the tenant: pack version, instances, jobs, dashboards version of the instance."""
    packs = t.ok("GET", "/xsoar/contentpacks/metadata/installed")
    r = t.ok("POST", "/xsoar/settings/integration/search", {"size": 1000})
    inst = {i.get("brand"): i for i in reversed(r.get("instances") or []) if i.get("brand") in INSTANCES}
    dm = inst.get("ThreatBriefDetectionManager") or {}
    dash = next((d.get("value") for d in dm.get("data") or [] if d.get("name") == "dashboards_version"), None)
    return {"pack": next((p.get("currentVersion") for p in packs if p.get("id") == "ThreatBrief"), None),
            "instances": sorted(inst), "jobs": sorted(set(_jobs_by_name(t)) & {j[0] for j in JOBS}), "dashboards": dash or None}


def need_tenant() -> Tenant:
    t = STATE.get("tenant")
    if not t:
        raise RuntimeError("step 1 first: connect to the tenant")
    return t


# ------------------------------------------------------------------ steps


def step_check(body: dict) -> dict:
    t = Tenant(body.get("url", ""), body.get("key_id", ""), body.get("key", ""))
    checks = []

    def check(label: str, fn, hint: str = ""):
        try:
            detail = fn()
            checks.append({"label": label, "ok": True, "detail": detail or ""})
            return True
        except Exception as exc:  # noqa: BLE001
            checks.append({"label": label, "ok": False, "detail": str(exc)[:300], "hint": hint})
            return False

    perm = "Give the API key a role that can manage the content (for example Instance Administrator)."
    if not check("Tenant reachable and API key valid", lambda: (t.ok("POST", "/public_api/v1/healthcheck", {"request_data": {}}), "")[1],
                 "Check the API URL (Settings > Configurations > API Keys > Copy API URL), the key ID and the key."):
        return {"ok": False, "checks": checks}
    info = {}

    def about():
        a = t.ok("GET", "/xsoar/about")
        info["version"] = a.get("demistoVersion")
        if a.get("productMode") not in (None, "xsiam"):
            raise RuntimeError(f"this tenant is {a.get('productMode')}, not Cortex XSIAM")
        return f"Cortex XSIAM, content version {a.get('demistoVersion')}"
    check("Cortex XSIAM content API", about, perm)
    check("Integrations and content packs", lambda: (t.ok("POST", "/xsoar/settings/integration/search", {"size": 1}), "")[1], perm)
    check("Correlation rules", lambda: (t.ok("POST", "/public_api/v1/correlations/get",
                                             {"request_data": {"filters": [], "search_from": 0, "search_to": 1}}), "")[1], perm)
    check("BIOC rules", lambda: (t.ok("POST", "/public_api/v1/bioc/get",
                                      {"request_data": {"filters": [], "search_from": 0, "search_to": 1}}), "")[1], perm)
    check("XQL library", lambda: (t.ok("POST", "/public_api/xql_library/get", {"request_data": {"xql_query_names": ["TB - none"]}}), "")[1], perm)
    users = []

    def get_users():
        r = t.ok("POST", "/public_api/v1/rbac/get_users", {"request_data": {}})
        for u in r.get("reply") or []:
            if u.get("user_email"):
                users.append({"email": u["user_email"], "name": f"{u.get('user_first_name') or ''} {u.get('user_last_name') or ''}".strip(),
                              "role": u.get("role_name") or ""})
        return f"{len(users)} users"
    check("Users (job owner)", get_users, perm)
    ok = all(c["ok"] for c in checks)
    found = {"pack": None, "instances": [], "jobs": [], "dashboards": None}
    if ok:
        STATE["tenant"] = t
        STATE["done"].add("tenant")
        log(f"tenant {t.api} connected ({info.get('version')})")
        try:
            found = installed_state(t)
        except Exception as exc:  # noqa: BLE001
            log(f"existing installation not read: {exc}")
    # update: the pack and the four instances are there. Anything less is an installation to finish or repair.
    update = bool(found["pack"]) and len(found["instances"]) == len(INSTANCES)
    STATE["update"], STATE["found"] = update, found
    if update:
        log(f"Threat Brief {found['pack']} found: update to {VERSION}, settings kept")
    users.sort(key=lambda u: (u["role"] not in ("Account Admin", "Instance Administrator"), u["email"]))
    return {"ok": ok, "checks": checks, "users": users, "ui": t.ui, "update": update, "found": found, "version": VERSION,
            "dashboards_version": DASHBOARDS_VERSION, "newer": bool(ver(found["pack"]) > ver(VERSION))}


def step_device_start(body: dict) -> dict:
    t = need_tenant()
    label = f"XSIAM {t.ui.replace('https://', '')}"[:60]
    status, r = request("POST", f"{TB_URL}/api/v1/device/code", body={"label": label})
    if status != 200:
        raise RuntimeError(f"tlpclear.fr refused the request ({status}): {r}")
    STATE["device"] = {"code": r["device_code"], "interval": r.get("interval", 5), "expires": time.time() + r.get("expires_in", 600)}
    try:
        webbrowser.open(r["verification_uri_complete"])
    except Exception:  # noqa: BLE001
        pass
    log(f"device code {r['user_code']} requested")
    return {"user_code": r["user_code"], "url": r["verification_uri_complete"]}


def step_device_poll(body: dict) -> dict:
    d = STATE.get("device")
    if not d:
        return {"state": "none"}
    if time.time() > d["expires"]:
        return {"state": "expired"}
    status, r = request("POST", f"{TB_URL}/api/v1/device/token", body={"device_code": d["code"]})
    if status == 200 and r.get("api_key"):
        STATE["tbk"], STATE["login"] = r["api_key"], r.get("login")
        STATE["device"] = None
        STATE["done"].add("tbk")
        log(f"Threat Brief key received for {r.get('login')}")
        return {"state": "ok", "login": r.get("login")}
    err = r.get("error") if isinstance(r, dict) else str(r)
    if err in ("authorization_pending", "slow_down"):
        return {"state": "pending"}
    return {"state": "error", "error": err, "detail": r.get("error_description") if isinstance(r, dict) else ""}


def step_tbk_manual(body: dict) -> dict:
    key = (body.get("key") or "").strip()
    if not re.fullmatch(r"tbk_[A-Za-z0-9_-]{32}", key):
        raise RuntimeError("a Threat Brief key looks like tbk_ followed by 32 characters")
    status, r = request("GET", f"{TB_URL}/api/v1/xsiam/schema", {"Authorization": f"Bearer {key}"})
    if status != 200:
        raise RuntimeError(f"tlpclear.fr refused the key ({status})")
    STATE["tbk"] = key
    STATE["done"].add("tbk")
    log("Threat Brief key checked")
    return {"ok": True}


def step_pack(body: dict) -> dict:
    t = need_tenant()
    before = next((p.get("currentVersion") for p in t.ok("GET", "/xsoar/contentpacks/metadata/installed")
                   if p.get("id") == "ThreatBrief"), None)
    if ver(before) > ver(VERSION):
        raise RuntimeError(f"Threat Brief {before} is installed and this installer carries {VERSION}: download the latest "
                           f"installer on {TB_URL}/account, an older pack is never installed over a newer one")
    content = base64.b64decode(PACK_ZIP_B64)
    raw, ctype = multipart({"skipVerify": "true", "skipValidation": "true"},
                           {"file": (f"ThreatBrief-{VERSION}.zip", content, "application/zip")})
    status, r = request("POST", t.api + "/xsoar/contentpacks/installed/upload", dict(t.headers, **{"Content-Type": ctype}),
                        raw=raw, timeout=300)
    if status not in (200, 201):
        raise RuntimeError(f"pack upload refused ({status}): {r}")
    installed = t.ok("GET", "/xsoar/contentpacks/metadata/installed")
    now = next((p.get("currentVersion") for p in installed if p.get("id") == "ThreatBrief"), None)
    for pb in PLAYBOOKS:  # playbooks of a pack must be adopted before a job can run them
        t.ok("PUT", "/xsoar/cm/playbook/adopt/ThreatBrief/" + urllib.parse.quote(pb), {})
    for _ in range(15):
        adopted = {p.get("id") for p in t.ok("GET", "/xsoar/playbooks/metadata?adopted=true")}
        if all(pb in adopted for pb in PLAYBOOKS):
            break
        time.sleep(3)
    STATE["done"].add("pack")
    log(f"pack ThreatBrief {now} installed{f' (was {before})' if before and before != now else ''}, playbooks adopted")
    return {"ok": True, "version": now, "previous": before}


def _instance_body(conf: dict, name: str, values: dict, existing: dict | None) -> dict:
    """Instance to save. On an existing instance every setting keeps its current value, a stored secret included (the
    tenant never returns it: the value goes back untouched, passwordChanged false). Only `values` are written, and a
    parameter the instance does not know yet takes its default."""
    current = {d.get("name"): d for d in (existing or {}).get("data") or []}
    data = []
    for p in conf["configuration"]:
        d = dict(p)
        if p["name"] in values:
            v = values[p["name"]]
            d["value"], d["hasvalue"] = v, v not in ("", None)
        elif p["name"] in current:
            d["value"], d["hasvalue"] = current[p["name"]].get("value"), bool(current[p["name"]].get("hasvalue"))
        else:
            v = p.get("defaultValue", "")
            d["value"], d["hasvalue"] = v, v not in ("", None)
        data.append(d)
    body = {"name": name, "brand": conf["id"], "category": conf.get("category", ""), "configuration": conf, "data": data,
            "enabled": "true", "engine": "", "engineGroup": "", "isIntegrationScript": True, "version": -1,
            "propagationLabels": ["all"], "incomingMapperId": "", "outgoingMapperId": "", "mappingId": "", "isLongRunning": False}
    if existing:
        body["id"], body["version"], body["name"] = existing["id"], existing.get("version", -1), existing.get("name") or name
        for k in ("enabled", "engine", "engineGroup", "propagationLabels", "incomingMapperId", "outgoingMapperId", "mappingId"):
            if existing.get(k) not in (None, ""):
                body[k] = existing[k]
    return body


EXCLUSIONS = [  # tlpclear.fr links are everywhere in Threat Brief content: they must never become indicators
    {"value": "tlpclear.fr", "type": "standard", "indicatorTypes": ["Domain"]},
    {"value": r"^https?://([a-z0-9-]+\.)*tlpclear\.fr([/:?#].*)?$", "type": "regex", "indicatorTypes": ["URL"]},
]


def _exclude_tlpclear(t: Tenant) -> None:
    status, current = t.call("GET", "/xsoar/indicators/whitelisted")
    have = {e.get("value") for e in current} if status == 200 and isinstance(current, list) else set()
    for e in EXCLUSIONS:
        if e["value"] in have:
            continue
        st, _ = t.call("POST", "/xsoar/indicators/whitelist/update",
                       dict(e, reason="Threat Brief site (tlpclear.fr): links in Threat Brief content must never become indicators."))
        log(f"exclusion list {e['value']}: {'added' if st == 200 else f'not added ({st})'}")


def _instances(t: Tenant) -> tuple[dict, dict]:
    r = t.ok("POST", "/xsoar/settings/integration/search", {"size": 1000})
    by_brand: dict = {}
    for i in r.get("instances") or []:
        by_brand.setdefault(i.get("brand"), i)
    return {c["id"]: c for c in r.get("configurations") or []}, by_brand


def step_instances(body: dict) -> dict:
    """Creates the missing instances and keeps the existing ones as they are. `rewrite` (repair) writes the connection
    settings of the existing instances again: Threat Brief key, URLs, tenant key of step 1."""
    t = need_tenant()
    confs, by_brand = _instances(t)
    rewrite = bool(body.get("rewrite"))
    if not STATE.get("tbk") and (rewrite or any(b not in by_brand for b in INSTANCES)):
        raise RuntimeError("step 2 first: Threat Brief key")
    tbk = STATE.get("tbk")

    def full(brand: str, replace: bool) -> dict:
        # on an existing instance the tenant only replaces a stored secret when passwordChanged is true
        cred = lambda pw, ident="": {"identifier": ident, "password": pw, "credential": "", "passwordChanged": replace}  # noqa: E731
        return {
            "ThreatBriefEventCollector": {"credentials": cred(tbk), "isFetchEvents": True, "url": TB_URL},
            "Threat Brief Feed": {"credentials": cred(tbk), "feed": True, "url": TB_URL},
            "ThreatBriefDetectionManager": {"credentials": cred(tbk), "url": TB_URL, "xsiam_url": t.api,
                                            "xsiam_credentials": cred(t.key, t.key_id), "dashboards_version": DASHBOARDS_VERSION},
            "ThreatBriefReputation": {},
        }[brand]
    _exclude_tlpclear(t)
    out = []
    for brand, name in INSTANCES.items():
        conf = confs.get(brand)
        if not conf:
            raise RuntimeError(f"integration {brand} not found: run step 3 again")
        existing = by_brand.get(brand)
        if not existing:
            values, what = full(brand, False), "created"
        elif rewrite:
            values, what = full(brand, True), "connection settings written again"
            values.pop("dashboards_version", None)
        else:  # an existing instance keeps everything; a Threat Brief key given at step 2 replaces the stored one
            values = {k: v for k, v in full(brand, True).items() if k == "credentials"} if tbk else {}
            what = "kept, Threat Brief key replaced" if values else "kept"
        inst = t.ok("PUT", "/xsoar/settings/integration", _instance_body(conf, name, values, existing))
        status, test = t.call("POST", "/xsoar/settings/integration/test", inst)
        good = status == 200 and isinstance(test, dict) and test.get("success")
        out.append({"name": inst.get("name", name), "ok": bool(good), "what": what,
                    "detail": what if good else (test.get("message") if isinstance(test, dict) else str(test))[:300]})
        log(f"instance {name}: {what}, {'test OK' if good else 'test failed'}")
    if all(o["ok"] for o in out):
        STATE["done"].add("instances")
    return {"ok": all(o["ok"] for o in out), "instances": out, "can_rewrite": bool(tbk)}


def step_data(body: dict) -> dict:
    t = need_tenant()
    counts = {}
    for s in DATASETS:
        r = t.xql(f"dataset = threatbrief_{s}_raw | comp count() as n", 400 * 1440)
        counts[s] = int(r["data"][0].get("n") or 0) if r["status"] == "SUCCESS" and r["data"] else 0
    ok = all(counts[s] > 0 for s in ("news", "iocs", "detections"))
    if ok:
        STATE["done"].add("data")
    return {"ok": ok, "counts": counts}


def _jobs_by_name(t: Tenant) -> dict:
    r = t.ok("POST", "/xsoar/jobs/search", {"page": 0, "size": 500})
    return {j.get("name"): j for j in (r.get("data") or [])}


def step_jobs(body: dict) -> dict:
    t = need_tenant()
    owner = (body.get("owner") or "").strip()
    existing = _jobs_by_name(t)
    reset = bool(body.get("reset"))
    for name, playbook, *_ in JOBS:  # a job of yours that only shares the name: never rewritten
        other = (existing.get(name) or {}).get("playbookId")
        if other and other != playbook:
            raise RuntimeError(f"a job named \"{name}\" already exists on the tenant and runs another playbook ({other}): "
                               "rename or delete it, then run this step again. It was not changed.")
    if not owner and (reset or any(name not in existing for name, *_ in JOBS)):
        raise RuntimeError("choose the owner of the jobs")
    STATE["owner"] = owner
    start = dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    out = []
    for name, playbook, cron, desc in JOBS:
        j = dict(existing.get(name) or {})
        if j and not reset:  # already there: schedule and owner stay as you set them
            STATE["job_ids"][name] = j.get("id")
            out.append({"name": name, "cron": j.get("cron") or cron, "next": j.get("nextRunTime"), "kept": True})
            log(f"job {name} kept ({j.get('cron')}, owner {j.get('owner')})")
            continue
        j.update({"name": name, "playbookId": playbook, "type": "Job", "owner": owner, "scheduled": True, "cronView": True,
                  "cron": cron, "recurrent": True, "startDate": j.get("startDate") or start, "timezone": "UTC",
                  "tags": ["threatbrief"], "shouldTriggerNew": True, "closePrevRun": True, "notifyOwner": False,
                  "details": desc})
        saved = t.ok("POST", "/xsoar/jobs", j)
        STATE["job_ids"][name] = saved.get("id")
        out.append({"name": name, "cron": cron, "next": saved.get("nextRunTime")})
        log(f"job {name} ready ({cron} UTC)")
    STATE["done"].add("jobs")
    return {"ok": True, "jobs": out}


def step_sync_start(body: dict) -> dict:
    t = need_tenant()
    jid = STATE["job_ids"].get("Threat Brief - Detection Sync") or _jobs_by_name(t)["Threat Brief - Detection Sync"]["id"]
    t.ok("POST", f"/xsoar/jobs/run/{jid}", {})
    STATE["sync_report"] = {"job": jid, "started": time.time()}
    log("first synchronisation started")
    return {"ok": True}


def step_sync_poll(body: dict) -> dict:
    t = need_tenant()
    rep = STATE.get("sync_report") or {}
    if not rep.get("job"):
        return {"state": "none"}
    j = t.ok("GET", f"/xsoar/jobs/{rep['job']}")
    iid = j.get("currentIncidentId") or j.get("investigationId")
    if j.get("runStatus") == "error" and not iid:
        return {"state": "error", "detail": "the job could not start (check that the owner exists and the playbooks are adopted)"}
    if not iid:
        return {"state": "pending"}
    status, inv = t.call("POST", f"/xsoar/investigation/{iid}", {"pageSize": 100})
    text = ""
    for e in (inv.get("entries") or []) if isinstance(inv, dict) else []:
        c = str(e.get("contents") or "")
        if "Threat Brief detection sync" in c or c.startswith("Failed to execute"):
            text = c
    if not text:
        return {"state": "pending"}
    STATE["done"].add("sync")
    STATE["sync_text"] = text
    log("first synchronisation finished")
    return {"state": "ok", "report": text}


def step_counts(body: dict) -> dict:
    t = need_tenant()
    crs, start = [], 0
    while True:
        r = t.ok("POST", "/public_api/v1/correlations/get", {"request_data": {"filters": [], "search_from": start, "search_to": start + 100}})
        objs = (r.get("reply", r)).get("objects") or []
        crs += objs
        if len(objs) < 100:
            break
        start += 100
    biocs = (t.ok("POST", "/public_api/v1/bioc/get", {"request_data": {"filters": [], "search_from": 0, "search_to": 100}}).get("objects") or [])
    lib = (t.ok("POST", "/public_api/xql_library/get", {"request_data": {"xql_query_tags": ["ThreatBrief"]}}).get("reply") or {})
    tb_cr = [c for c in crs if "[tb:" in (c.get("description") or "")]
    tb_bioc = [b for b in biocs if "[tb:" in (b.get("comment") or "")]
    return {"correlations": len(tb_cr), "correlations_enabled": sum(bool(c.get("is_enabled")) for c in tb_cr),
            "biocs": len(tb_bioc), "biocs_enabled": sum(str(b.get("status", "")).lower() == "enabled" for b in tb_bioc),
            "library": lib.get("queries_count", 0), "ui": t.ui,
            "links": {"correlations": f"{t.ui}/detection-rules/correlations", "biocs": f"{t.ui}/detection-rules/bioc",
                      "jobs": f"{t.ui}/jobs", "dashboards": f"{t.ui}/dashboards", "library": f"{t.ui}/xql-library"}}


def step_dashboards_done(body: dict) -> dict:
    STATE["done"].add("dashboards")
    log("dashboards imported (confirmed by the user)")
    try:  # the weekly review compares this value with the version published by Threat Brief
        t = need_tenant()
        confs, by_brand = _instances(t)
        dm = by_brand.get("ThreatBriefDetectionManager")
        cur = next((d.get("value") for d in (dm or {}).get("data") or [] if d.get("name") == "dashboards_version"), None)
        if dm and cur != DASHBOARDS_VERSION:
            t.ok("PUT", "/xsoar/settings/integration", _instance_body(confs["ThreatBriefDetectionManager"], dm.get("name"),
                                                                    {"dashboards_version": DASHBOARDS_VERSION}, dm))
            log(f"Detection Manager: dashboards version {cur} -> {DASHBOARDS_VERSION}")
    except Exception as exc:  # noqa: BLE001
        log(f"dashboards version not recorded: {exc}")
    return {"ok": True}


STEPS = {"check": step_check, "device_start": step_device_start, "device_poll": step_device_poll, "tbk_manual": step_tbk_manual,
         "pack": step_pack, "instances": step_instances, "data": step_data, "jobs": step_jobs, "sync_start": step_sync_start,
         "sync_poll": step_sync_poll, "counts": step_counts, "dashboards_done": step_dashboards_done}

# ------------------------------------------------------------------ web assistant

TOKEN = secrets.token_urlsafe(24)
PAGE = r"""__PAGE__"""


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "ThreatBriefInstaller"

    def log_message(self, *a):  # quiet
        pass

    def _authorized(self) -> bool:
        q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
        return q.get("t", [""])[0] == TOKEN or self.headers.get("X-TB-Token") == TOKEN

    def _send(self, code: int, body: bytes, ctype: str, extra: dict | None = None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; img-src 'self' data:")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urllib.parse.urlparse(self.path).path
        if not self._authorized():
            return self._send(403, b"Open the link printed by the installer.", "text/plain")
        if path == "/":
            page = PAGE.replace("__TOKEN__", TOKEN).replace("__VERSION__", VERSION).replace("__TB_URL__", TB_URL)
            return self._send(200, page.encode(), "text/html; charset=utf-8")
        if path == "/dashboards.json":
            return self._send(200, base64.b64decode(DASHBOARDS_B64), "application/json",
                              {"Content-Disposition": f'attachment; filename="ThreatBrief_Dashboards_{DASHBOARDS_VERSION}.json"'})
        if path == "/log.txt":
            return self._send(200, "\n".join(STATE["log"]).encode(), "text/plain; charset=utf-8",
                              {"Content-Disposition": 'attachment; filename="threatbrief-install.log"'})
        return self._send(404, b"not found", "text/plain")

    def do_POST(self):
        path = urllib.parse.urlparse(self.path).path
        if not self._authorized() or self.headers.get("Origin") not in (None, f"http://127.0.0.1:{self.server.server_port}"):
            return self._send(403, b"{}", "application/json")
        n = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(n) or b"{}") if n else {}
        name = path.rsplit("/", 1)[-1]
        if name == "quit":
            self._send(200, b'{"ok":true}', "application/json")
            threading.Thread(target=lambda: (time.sleep(0.5), self.server.shutdown()), daemon=True).start()
            return
        fn = STEPS.get(name)
        if not fn:
            return self._send(404, b"{}", "application/json")
        try:
            with LOCK:
                out = fn(body)
            out = dict(out, done=sorted(STATE["done"]))
            return self._send(200, json.dumps(out).encode(), "application/json")
        except Exception as exc:  # noqa: BLE001
            log(f"{name}: {exc}")
            return self._send(200, json.dumps({"error": str(exc)}).encode(), "application/json")


def main() -> None:
    if sys.version_info < (3, 9):
        sys.exit("Python 3.9 or later is required.")
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    url = f"http://127.0.0.1:{server.server_port}/?t={TOKEN}"
    print(f"\nThreat Brief installer {VERSION} for Cortex XSIAM\n\nOpen this link if your browser does not open by itself:\n  {url}\n"
          "\nClose the assistant (button at the end) or press Ctrl+C to stop.\n", flush=True)
    threading.Timer(0.8, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    print("Installer stopped.")


if __name__ == "__main__":
    main()
