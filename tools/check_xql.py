#!/usr/bin/env python3
"""Syntax check of the pack queries against a tenant, without creating anything on it.

Reads a JSON list of phrases on stdin. Uses the XQL public API (XSIAM_API_URL, XSIAM_API_KEY_ID, XSIAM_API_KEY).
A query on a dataset that does not exist yet answers "Datasets not found" only once it has parsed: that counts as OK.
"""
import json, os, sys, time, urllib.error, urllib.request

URL = os.environ["XSIAM_API_URL"].rstrip("/")
H = {"x-xdr-auth-id": os.environ["XSIAM_API_KEY_ID"], "Authorization": os.environ["XSIAM_API_KEY"], "Content-Type": "application/json"}


def call(path, body):
    req = urllib.request.Request(URL + path, data=json.dumps(body).encode(), headers=H, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=90) as r:
            return 200, json.load(r)
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


bad = 0
for i, q in enumerate(json.load(sys.stdin)):
    now = int(time.time() * 1000)
    code, r = call("/public_api/v1/xql/start_xql_query", {"request_data": {"query": q, "timeframe": {"from": now - 86400000, "to": now}}})
    reply = r.get("reply")
    extra = reply.get("err_extra") if isinstance(reply, dict) else {}
    msg = reply.get("err_msg", "") if isinstance(reply, dict) else ""
    if code == 200:  # the query runs: wait for the result, field errors only show there
        for _ in range(60):
            c2, res = call("/public_api/v1/xql/get_query_results", {"request_data": {"query_id": reply, "pending_flag": True, "limit": 1}})
            st = (res.get("reply") or {}).get("status") if isinstance(res.get("reply"), dict) else None
            if st != "PENDING":
                break
            time.sleep(2)
        if st == "SUCCESS":
            verdict = "OK (ran)"
        else:
            bad += 1
            verdict = f"FAIL ran: {json.dumps(res.get('reply'))[:300]}"
    elif code == 403 and "Datasets not found" in msg:
        verdict = "OK (parsed, dataset absent)"
    else:
        bad += 1
        pe = extra.get("parse_err") if isinstance(extra, dict) else None
        verdict = f"FAIL {code} {msg} {json.dumps(pe or extra)[:300]}"
    print(f"{i:02d} {verdict}")
    time.sleep(1)
print("failures:", bad)
