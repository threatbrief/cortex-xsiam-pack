#!/usr/bin/env python3
"""Generates the three job playbooks of the pack (one command task each). The installer creates the jobs."""
from __future__ import annotations

import uuid
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "Packs" / "ThreatBrief" / "Playbooks"
NS = uuid.UUID("0c4e5c2e-8f7b-4f0e-9a51-2b1d0f6f7c33")

PLAYBOOKS = [
    ("Threat Brief - Detection Sync", "threatbrief-sync-detections", {},
     "Daily job. Creates or updates the Threat Brief correlation rules, XQL BIOCs and XQL library queries of the tenant. "
     "New rules are always created disabled; enabled or locally modified rules are never changed."),
    ("Threat Brief - Detection Review", "threatbrief-review-detections", {"days": "7"},
     "Weekly job. Reviews every Threat Brief rule on the tenant: alerts, false positives, noisy and broken rules, "
     "upstream updates, retired rules and new dashboards. The report is in the War Room of the job."),
    ("Threat Brief - Alert Enrichment", "threatbrief-enrich-alerts", {"hours": "3"},
     "Hourly job. Adds the Threat Brief context of the matched indicators as a comment on new Threat Brief alerts."),
    ("Threat Brief - Data Collection", "threatbrief-collect", {},
     "Hourly job, Cortex XDR only. Collects the new Threat Brief rows into the Threat Brief datasets, on tenants where the "
     "platform does not schedule the event collector. Not used on Cortex XSIAM, where the collector runs by itself.",
     "ThreatBriefEventCollector"),
]


def task(tid: str, name: str, ttype: str, x: int, y: int, nxt: list[str], **extra) -> dict:
    t_uuid = str(uuid.uuid5(NS, name + tid))
    t = {"id": tid, "taskid": t_uuid, "type": ttype,
         "task": {"id": t_uuid, "version": -1, "name": name, "description": extra.pop("description", ""),
                  "type": ttype, "iscommand": extra.pop("iscommand", False), "brand": extra.pop("brand", "")},
         "separatecontext": False, "continueonerrortype": "", "view": f'{{\n  "position": {{\n    "x": {x},\n    "y": {y}\n  }}\n}}',
         "note": False, "timertriggers": [], "ignoreworker": False, "skipunavailable": False, "quietmode": 0,
         "isoversize": False, "isautoswitchedtoquietmode": False}
    if "script" in extra:
        t["task"]["script"] = extra.pop("script")
    if nxt:
        t["nexttasks"] = {"#none#": nxt}
    t.update(extra)
    return t


def build() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    for name, cmd, args, desc, *rest in PLAYBOOKS:
        brand = rest[0] if rest else "ThreatBriefDetectionManager"
        tasks = {
            "0": task("0", "", "start", 450, 50, ["1"]),
            "1": task("1", cmd, "regular", 450, 230, ["2"], iscommand=True, brand=brand,
                      script=f"{brand}|||{cmd}", description=desc,
                      scriptarguments={k: {"simple": v} for k, v in args.items()}),
            "2": task("2", "Done", "title", 450, 410, []),
        }
        doc = {"id": name, "version": -1, "name": name, "description": desc, "starttaskid": "0", "tasks": tasks,
               "view": '{\n  "linkLabelsPosition": {},\n  "paper": {\n    "dimensions": {\n      "height": 420,\n      "width": 380,\n      "x": 450,\n      "y": 50\n    }\n  }\n}',
               "inputs": [], "outputs": [], "tests": ["No tests (auto formatted)"], "fromversion": "8.4.0",
               "marketplaces": ["marketplacev2"]}
        fn = OUT / f"{name.replace(' - ', '_-_').replace(' ', '_')}.yml"
        fn.write_text(yaml.safe_dump(doc, sort_keys=False, allow_unicode=True, width=1000), "utf-8")
        (OUT / f"{fn.stem}_README.md").write_text(f"{desc}\n\nCreated as a job by the Threat Brief installer.\n", "utf-8")


if __name__ == "__main__":
    build()
    print("ok")
