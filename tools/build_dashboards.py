#!/usr/bin/env python3
"""Generates the XSIAM dashboards of the Threat Brief pack (Packs/ThreatBrief/XSIAMDashboards).

Each widget is declared once (query + view); the script writes the dashboard JSON in the format used by the official
packs (dashboards_data + widgets_data) and `queries.json`, the list of every phrase, used by tools/check_xql.py.

Conventions (data dictionary, 26/11/2026):
- latest state of an item: `dedup story_id by desc ingested_at` (rows are revised when they change);
- multi-value fields arrive as JSON strings (no parsing rule in a custom pack): tools/xql_arrays.inline converts them
  at query time, then `arrayexpand <field>` before counting;
- editorial rows exist in `lang = "fr"` and `lang = "en"` (two separately written editions): widgets use English.
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from xql_arrays import inline  # noqa: E402
OUT = ROOT / "dist"  # one file with the four dashboards, imported once (Dashboard Manager > Import)
VERSION = "1.3.0"
LANG = "en"
DAY, WEEK, MONTH = 86_400_000, 7 * 86_400_000, 30 * 86_400_000

NEWS = "dataset = threatbrief_news_raw"
VULNS = "dataset = threatbrief_vulns_raw | dedup story_id by desc ingested_at"
IOCS = "dataset = threatbrief_iocs_raw | dedup story_id by desc ingested_at"
ARTS = "dataset = threatbrief_artifacts_raw | dedup story_id by desc ingested_at"
DETS = "dataset = threatbrief_detections_raw"


def recent(days: int, field: str = "edition_date") -> str:
    """Date filter on the Threat Brief date of the item, not on _time (rows are re-sent when revised)."""
    return (f' | alter _d = parse_timestamp("%Y-%m-%d", arrayindex(regextract(to_string({field}), "^([0-9-]{{10}})"), 0)) '
            f'| filter _d != null and timestamp_diff(current_time(), _d, "DAY") <= {days}')


def news(record_type: str) -> str:
    return f'{NEWS} | filter record_type = "{record_type}" and lang = "{LANG}" | dedup item_id by desc ingested_at'


def latest(record_type: str) -> str:
    """Items of the latest edition or letter only (a dedup by rank kept older items whose rank is absent today)."""
    return f'{news(record_type)} | windowcomp max(edition_date) as latest_ed | filter edition_date = latest_ed'


def view(kind: str, funcs: list | None = None, **opts) -> tuple[str, dict]:
    """`view graph` clause and its viewOptions, built from the same options. funcs: [(name, arg1, arg2)], e.g.
    ("seriescolor", "critical", "#e5484d") or ("valuecolor", "block", "#e5484d")."""
    if kind == "table":
        return "", {"type": "table", "commands": []}
    parts, cmds = [f"type = {kind}"], []
    for k, v in opts.items():
        if isinstance(v, bool):
            val = "`true`" if v else "`false`"
            cmds.append({"command": {"op": "=", "name": k, "value": "true" if v else "false"}})
        elif k in ("header", "xaxistitle", "yaxistitle"):
            val = f'"{v}"'
            cmds.append({"command": {"op": "=", "name": k, "value": f'"{v}"'}})
        else:
            val = str(v)
            cmds.append({"command": {"op": "=", "name": k, "value": str(v)}})
        parts.append(f"{k} = {val}")
    for name, *args in funcs or []:
        parts.append(f'{name}({",".join(chr(34) + a + chr(34) for a in args)})')
        cmds.append({"func": {"args": [f'"{a}"' for a in args], "name": name}})
    return " | view graph " + " ".join(parts), {"type": kind, "commands": cmds}


SEV_COLORS = [("critical", "#e5484d"), ("high", "#f5a524"), ("medium", "#e2c541"), ("low", "#4c9aff"), ("info", "#8b98a5")]
ACTION_COLORS = [("block", "#e5484d"), ("hunt", "#f5a524"), ("info", "#4c9aff")]
VERDICT_COLORS = [("malicious", "#e5484d"), ("suspicious", "#f5a524"), ("conflicting", "#b07cff"), ("clean", "#3fb68b"),
                  ("unknown", "#8b98a5")]
DOMAIN_COLORS = [("vulnerability", "#e5484d"), ("ransomware", "#b5179e"), ("espionage", "#7b61ff"), ("supply_chain", "#f5a524"),
                 ("fraud", "#e2c541"), ("ai", "#00b4d8"), ("identity", "#4c9aff"), ("cloud", "#48cae4"), ("regulation", "#3fb68b"),
                 ("other", "#8b98a5"), ("event", "#adb5bd")]
ACCENT = "#3fb68b"


def colors(fn: str, pairs) -> list:
    return [(fn, k, c) for k, c in pairs]


def sev_by_day(days: int) -> str:
    """One row per day with one column per severity: a two-key comp gives one row per (day, severity) and the
    widget only draws the first rows, so the chart lost most of the period."""
    return (f'{news("article")}{recent(days)} | alter day = arrayindex(regextract(to_string(edition_date), "^([0-9-]{{10}})"), 0) '
            '| comp sum(if(severity = "critical", 1, 0)) as critical, sum(if(severity = "high", 1, 0)) as high, '
            'sum(if(severity = "medium", 1, 0)) as medium, sum(if(severity = "low", 1, 0)) as low by day | sort asc day')


W = dict  # widget spec: title, description, query, view (kind, opts), width, height, time


def widget(title: str, description: str, query: str, kind: str = "table", width: float = 50, height: int = 400,
           time: int = WEEK, funcs: list | None = None, **opts) -> dict:
    return W(title=title, description=description, query=query, kind=kind, opts=opts, width=width, height=height, time=time,
             funcs=funcs or [])


DASHBOARDS = {
    "ThreatBrief_SecOps": {
        "name": "Threat Brief - SecOps",
        "description": "Daily Threat Brief for the SOC: vigilance, what to block and hunt, what to patch first, the essentials "
                       "of the day with their SOC actions and the new detection rules.",
        "rows": [
            [
                widget("IOCs to block", "Active Threat Brief indicators with the block action.",
                       f'{IOCS} | filter ioc_status = "active" and action = "block" | comp count() as Indicators',
                       "single", width=20, height=180, time=MONTH * 3, subtype="standard", yaxis="Indicators",
                       funcs=[("seriescolor", "Indicators", "#e5484d")]),
                widget("IOCs to hunt", "Active Threat Brief indicators with the hunt action.",
                       f'{IOCS} | filter ioc_status = "active" and action = "hunt" | comp count() as Indicators',
                       "single", width=20, height=180, time=MONTH * 3, subtype="standard", yaxis="Indicators",
                       funcs=[("seriescolor", "Indicators", "#f5a524")]),
                widget("Exploited CVEs (7 days)", "CVEs cited by Threat Brief with confirmed exploitation, last 7 days.",
                       f'{VULNS}{recent(7, "last_cited_tb")} | filter exploitation_status = "exploited" | comp count() as CVEs',
                       "single", width=20, height=180, time=MONTH * 3, subtype="standard", yaxis="CVEs",
                       funcs=[("seriescolor", "CVEs", "#e5484d")]),
                widget("CISA KEV overdue", "CVEs cited by Threat Brief whose CISA KEV due date is past.",
                       f'{VULNS} | filter kev = true and kev_overdue = true | comp count() as CVEs',
                       "single", width=20, height=180, time=MONTH * 3, subtype="standard", yaxis="CVEs",
                       funcs=[("seriescolor", "CVEs", "#b5179e")]),
                widget("New detection rules (7 days)", "Detection rules published in the last 7 days (experimental).",
                       f'{DETS} | filter record_type = "rule" and lang = "{LANG}" | dedup rule_id by desc ingested_at{recent(7, "published_at")} '
                       '| comp count() as Rules',
                       "single", width=20, height=180, time=MONTH * 3, subtype="standard", yaxis="Rules",
                       funcs=[("seriescolor", "Rules", ACCENT)]),
            ],
            [
                widget("Vigilance level (30 days)", "Daily vigilance level of the edition: 4 critical, 3 elevated, 2 moderate, 1 low.",
                       f'{news("edition")} | alter Level = if(vigilance_level in ("critique", "critical"), 4, '
                       'vigilance_level in ("elevee", "élevée", "elevated", "high"), 3, '
                       'vigilance_level in ("moderee", "modere", "modérée", "moderate", "medium"), 2, 1) '
                       f'{recent(30)} | sort asc edition_date | fields edition_date, Level',
                       "line", width=40, height=360, time=MONTH * 3, header="Vigilance", xaxis="edition_date", yaxis="Level",
                       funcs=[("seriescolor", "Level", "#f5a524")]),
                widget("News by severity (14 days)", "Articles of the editions per day and severity.",
                       sev_by_day(14),
                       "column", width=60, height=360, time=MONTH, subtype="stacked", header="Articles by severity",
                       xaxis="day", yaxis="critical,high,medium,low", funcs=colors("seriescolor", SEV_COLORS[:4])),
            ],
            [
                widget("Active IOCs by verdict", "Consensus of VirusTotal, WildFire and abuse.ch on the active indicators.",
                       f'{IOCS} | filter ioc_status = "active" | comp count() as Indicators by verdict_consensus',
                       "pie", width=33, height=380, time=MONTH * 3, subtype="full", header="Verdicts",
                       xaxis="verdict_consensus", yaxis="Indicators", funcs=colors("valuecolor", VERDICT_COLORS)),
                widget("Active IOCs by type and action", "Active indicators by type and Threat Brief action.",
                       f'{IOCS} | filter ioc_status = "active" | comp count() as Indicators by indicator_type, action',
                       "column", width=34, height=380, time=MONTH * 3, subtype="stacked", header="Indicators",
                       xaxis="indicator_type", yaxis="Indicators", series="action", funcs=colors("seriescolor", ACTION_COLORS)),
                widget("Top CVEs by Threat Brief risk", "CVEs with the highest Threat Brief risk score (KEV, EPSS, exploitation, citations).",
                       f'{VULNS} | filter risk_score_tb != null | sort desc risk_score_tb | limit 10 | alter Risk = risk_score_tb | fields cve_id, Risk',
                       "column", width=33, height=380, time=MONTH * 3, subtype="grouped", layout="horizontal", header="Risk score",
                       xaxis="cve_id", yaxis="Risk", funcs=[("seriescolor", "Risk", "#e5484d")]),
            ],
            [
                widget("Essentials of the latest edition", "The essential items of the latest edition, by rank.",
                       f'{latest("essentiel")} | sort asc item_rank '
                       '| fields severity, summary, tb_url',
                       width=60, height=400, time=DAY * 4),
                widget("Vigilance today", "Vigilance level and rationale of the latest edition.",
                       f'{news("edition")} | sort desc edition_date | limit 1 '
                       '| alter vigilance_level = if(vigilance_level in ("critique", "critical"), "critical", '
                       'vigilance_level in ("elevee", "élevée", "elevated", "high"), "elevated", '
                       'vigilance_level in ("moderee", "modere", "modérée", "moderate", "medium"), "moderate", "low") '
                       '| fields vigilance_level, vigilance_text, tb_url',
                       width=40, height=400, time=DAY * 4),
            ],
            [
                widget("Indicators to block", "Active block indicators, highest Threat Brief score first.",
                       f'{IOCS} | filter ioc_status = "active" and action = "block" | sort desc tb_ioc_score, desc last_seen '
                       '| fields indicator_type, indicator_value, verdict_consensus, vt_malicious, wf_verdict, tb_ioc_score, tb_url',
                       width=60, height=400, time=MONTH * 3),
                widget("CISA KEV due dates", "CVEs cited by Threat Brief that are in CISA KEV, nearest due date first.",
                       f'{VULNS} | filter kev = true and kev_overdue = false | sort asc kev_due_date '
                       '| fields kev_due_date, cve_id, products, epss_score, tb_url',
                       width=40, height=400, time=MONTH * 3),
            ],
            [
                widget("Articles and SOC actions (latest edition)", "Articles of the latest edition with the action recommended to the SOC.",
                       f'{latest("article")} '
                       '| sort desc severity_score, asc section_rank, asc item_rank | fields edition_date, severity, title, soc_action, tb_url',
                       width=100, height=460, time=DAY * 2),
            ],
            [
                widget("YARA scan matches, Threat Brief rules (30 days)",
                       "Files matched by a Threat Brief YARA rule during an on-demand YARA scan (dataset xdr_yara_scan_data). "
                       "Empty until a scan is run; YARA scans need Windows endpoints with agent 9.4 or later.",
                       'dataset = xdr_yara_scan_data | filter yara_rule_name ~= "^TB_" | sort desc _time '
                       '| fields _time, endpoint_name, yara_rule_name, file_name, file_paths, file_sha256, file_signer, scan_id',
                       width=100, height=380, time=MONTH),
            ],
        ],
    },
    "ThreatBrief_Exec": {
        "name": "Threat Brief - Exec",
        "description": "Threat Brief Exec for management: headline numbers, the threat landscape at a glance, the 60-second "
                       "summary, decisions to take, deadlines, compliance and upcoming events.",
        "rows": [
            [
                widget("Critical and high news (7 days)", "Articles rated critical or high over the last 7 days.",
                       f'{news("article")}{recent(7)} | filter severity in ("critical", "high") | comp count() as Articles',
                       "single", width=25, height=180, time=WEEK, subtype="standard", yaxis="Articles",
                       funcs=[("seriescolor", "Articles", "#e5484d")]),
                widget("Exploited vulnerabilities (30 days)", "CVEs cited by Threat Brief with confirmed exploitation.",
                       f'{VULNS}{recent(30, "last_cited_tb")} | filter exploitation_status = "exploited" | comp count() as CVEs',
                       "single", width=25, height=180, time=MONTH * 3, subtype="standard", yaxis="CVEs",
                       funcs=[("seriescolor", "CVEs", "#f5a524")]),
                widget("Deadlines within 7 days", "Regulatory and patching deadlines in the next 7 days.",
                       f'{news("exec_deadline")} | dedup event_date, deadline_authority by desc edition_date '
                       '| filter days_until >= 0 and days_until <= 7 | comp count() as Deadlines',
                       "single", width=25, height=180, time=MONTH, subtype="standard", yaxis="Deadlines",
                       funcs=[("seriescolor", "Deadlines", "#b5179e")]),
                widget("Decisions proposed (7 days)", "Decisions proposed by the Exec letters of the last 7 days.",
                       f'{news("exec_decision")}{recent(7)} | comp count() as Decisions', "single", width=25, height=180, time=MONTH,
                       subtype="standard", yaxis="Decisions", funcs=[("seriescolor", "Decisions", "#4c9aff")]),
            ],
            [
                widget("News by severity (14 days)", "Articles per day and severity.",
                       sev_by_day(14),
                       "column", width=60, height=380, time=MONTH, subtype="stacked", header="Articles by severity",
                       xaxis="day", yaxis="critical,high,medium,low", funcs=colors("seriescolor", SEV_COLORS[:4])),
                widget("Threats by domain (30 days)", "Articles by threat domain.",
                       f'{news("article")}{recent(30)} | filter domain != null | comp count() as Articles by domain | sort desc Articles',
                       "pie", width=40, height=380, time=MONTH, subtype="full", header="Domains", xaxis="domain",
                       yaxis="Articles", funcs=colors("valuecolor", DOMAIN_COLORS)),
            ],
            [
                widget("Countries targeted (30 days)", "Countries named as targets in the articles.",
                       f'{news("article")}{recent(30)} | arrayexpand countries | filter countries != null | comp count() as Articles by countries',
                       "map", width=50, height=400, time=MONTH, header="Countries", xaxis="countries", yaxis="Articles"),
                widget("Sectors exposed (30 days)", "Sectors named in the articles.",
                       f'{news("article")}{recent(30)} | arrayexpand sectors | filter sectors != null | comp count() as Articles by sectors '
                       '| sort desc Articles | limit 12',
                       "column", width=50, height=400, time=MONTH, subtype="grouped", layout="horizontal", header="Sectors",
                       xaxis="sectors", yaxis="Articles", funcs=[("seriescolor", "Articles", "#7b61ff")]),
            ],
            [
                widget("In 60 seconds (latest letter)", "The 60-second summary of the latest Exec letter.",
                       f'{latest("exec_sixty")} | sort asc item_rank | fields severity, summary, tb_url',
                       width=60, height=380, time=DAY * 4),
                widget("Key figures (latest letter)", "Key figures of the latest Exec letter.",
                       f'{latest("exec_figure")} | sort asc item_rank | fields figure_value, figure_label',
                       width=40, height=380, time=DAY * 4),
            ],
            [
                widget("Decisions to take (latest letter)", "Decisions proposed by the latest Exec letter.",
                       f'{latest("exec_decision")} | sort asc item_id '
                       '| fields decision_label, decision_text, tb_url',
                       width=60, height=400, time=DAY * 4),
                widget("Upcoming deadlines", "Regulatory and patching deadlines still ahead (latest wording).",
                       f'{news("exec_deadline")} | dedup event_date, deadline_authority by desc edition_date '
                       '| filter days_until >= 0 | sort asc event_date | fields event_date, days_until, deadline_authority, summary',
                       width=40, height=400, time=MONTH),
            ],
            [
                widget("Agenda", "Upcoming conferences, regulatory dates and events.",
                       f'{news("agenda")} | filter days_until >= 0 | dedup title by desc edition_date | sort asc event_date '
                       '| fields event_date, days_until, agenda_scope, title, tb_url',
                       width=50, height=400, time=MONTH),
                widget("Compliance (30 days)", "Compliance items of the Exec letters (NIS2, DORA, AI Act, CRA...).",
                       f'{news("exec_compliance")}{recent(30)} | dedup title by desc edition_date | sort desc edition_date '
                       '| fields edition_date, title, tb_url',
                       width=50, height=400, time=MONTH),
            ],
        ],
    },
    "ThreatBrief_CTI": {
        "name": "Threat Brief - CTI",
        "description": "Threat landscape from Threat Brief: ransomware claims, actors, malware, ATT&CK techniques, cited CVEs "
                       "and source coverage.",
        "rows": [
            [
                widget("Ransomware claims (7 days)", "Claims published on leak sites (ransomware.live) over the last 7 days.",
                       f'{NEWS} | filter record_type = "ransom_claim" | dedup item_id by desc ingested_at{recent(7)} | comp count() as Claims', "single", width=25, height=180, time=MONTH,
                       subtype="standard", yaxis="Claims", funcs=[("seriescolor", "Claims", "#b5179e")]),
                widget("Active ransomware groups (30 days)", "Groups with at least one claim over the last 30 days.",
                       f'{NEWS} | filter record_type = "ransom_claim" | dedup item_id by desc ingested_at{recent(30)} | comp count_distinct(ransom_group) as Groups', "single", width=25, height=180,
                       time=MONTH, subtype="standard", yaxis="Groups", funcs=[("seriescolor", "Groups", "#e5484d")]),
                widget("Victim countries (30 days)", "Countries with at least one ransomware victim over the last 30 days.",
                       f'{NEWS} | filter record_type = "ransom_claim" | dedup item_id by desc ingested_at{recent(30)} | filter victim_country != null | comp count_distinct(victim_country) as Countries',
                       "single", width=25, height=180, time=MONTH, subtype="standard", yaxis="Countries",
                       funcs=[("seriescolor", "Countries", "#f5a524")]),
                widget("CVEs cited (30 days)", "CVEs cited by Threat Brief over the last 30 days.",
                       f'{VULNS}{recent(30, "last_cited_tb")} | comp count() as CVEs', "single", width=25, height=180,
                       time=MONTH * 3, subtype="standard", yaxis="CVEs", funcs=[("seriescolor", "CVEs", "#4c9aff")]),
            ],
            [
                widget("Ransomware claims per day (30 days)", "Claims published on leak sites (ransomware.live), per day.",
                       f'{NEWS} | filter record_type = "ransom_claim" | dedup item_id by desc ingested_at{recent(30)} | comp count() as Claims by edition_date | sort asc edition_date',
                       "line", width=60, height=380, time=MONTH, header="Ransomware claims", xaxis="edition_date", yaxis="Claims",
                       funcs=[("seriescolor", "Claims", "#b5179e")]),
                widget("Top ransomware groups (30 days)", "Groups with the most claims.",
                       f'{NEWS} | filter record_type = "ransom_claim" | dedup item_id by desc ingested_at{recent(30)} | comp count() as Claims by ransom_group | sort desc Claims | limit 15',
                       "column", width=40, height=380, time=MONTH, subtype="grouped", layout="horizontal",
                       header="Top groups", xaxis="ransom_group", yaxis="Claims", funcs=[("seriescolor", "Claims", "#e5484d")]),
            ],
            [
                widget("Claims by victim country (30 days)", "Ransomware claims by victim country.",
                       f'{NEWS} | filter record_type = "ransom_claim" | dedup item_id by desc ingested_at{recent(30)} | filter victim_country != null | comp count() as Claims by victim_country',
                       "map", width=50, height=400, time=MONTH, header="Victim countries", xaxis="victim_country", yaxis="Claims"),
                widget("Claims by victim sector (30 days)", "Ransomware claims by victim sector.",
                       f'{NEWS} | filter record_type = "ransom_claim" | dedup item_id by desc ingested_at{recent(30)} | filter victim_sector != null and victim_sector != "Not Found" | comp count() as Claims by victim_sector '
                       '| sort desc Claims | limit 12',
                       "pie", width=50, height=400, time=MONTH, subtype="full", header="Victim sectors", xaxis="victim_sector",
                       yaxis="Claims"),
            ],
            [
                widget("Top ATT&CK techniques (30 days)", "ATT&CK techniques cited in articles and rules.",
                       f'{NEWS} | filter lang = "{LANG}" | dedup item_id by desc ingested_at{recent(30)} | arrayexpand attack_techniques '
                       '| filter attack_techniques != null | comp count() as Items by attack_techniques | sort desc Items | limit 15',
                       "column", width=50, height=400, time=MONTH, subtype="grouped", layout="horizontal",
                       header="ATT&CK techniques", xaxis="attack_techniques", yaxis="Items", funcs=[("seriescolor", "Items", "#7b61ff")]),
                widget("Actors and malware", "Threat actors and malware named in the active indicators.",
                       f'{IOCS} | filter ioc_status = "active" | alter name = arrayconcat(actors, malware) | arrayexpand name '
                       '| filter name != null | comp count() as Indicators by name | sort desc Indicators | limit 15',
                       "column", width=50, height=400, time=MONTH * 3, subtype="grouped", layout="horizontal",
                       header="Actors and malware", xaxis="name", yaxis="Indicators", funcs=[("seriescolor", "Indicators", "#e5484d")]),
            ],
            [
                widget("Source coverage (30 days)", "Primary sources of the articles and how many are corroborated by another source.",
                       f'{news("article")}{recent(30)} | comp sum(if(corroborated = true, 1, 0)) as Corroborated, '
                       'sum(if(corroborated = true, 0, 1)) as Single_source by primary_source '
                       '| alter Total = add(Corroborated, Single_source) | sort desc Total | limit 15 '
                       '| fields primary_source, Corroborated, Single_source',
                       "column", width=50, height=420, time=MONTH, subtype="stacked", layout="horizontal", header="Sources",
                       xaxis="primary_source", yaxis="Corroborated,Single_source",
                       funcs=[("seriescolor", "Corroborated", ACCENT), ("seriescolor", "Single_source", "#8b98a5")]),
                widget("Most cited CVEs", "CVEs cited in the most editions.",
                       f'{VULNS} | sort desc tb_citation_count | limit 15 '
                       '| fields cve_id, tb_citation_count, first_cited_tb, last_cited_tb, kev, exploitation_status, tb_url',
                       width=50, height=420, time=MONTH * 3),
            ],
        ],
    },
    "ThreatBrief_Agentic": {
        "name": "Threat Brief - Agentic & Supply chain",
        "description": "Malicious or compromised software artifacts (packages, IDE and browser extensions, MCP servers, AI agents "
                       "and models) reported by Threat Brief, and their presence on endpoints seen by Cortex AES.",
        "rows": [
            [
                widget("Artifacts reported (30 days)", "Artifacts reported by Threat Brief over the last 30 days.",
                       f'{ARTS}{recent(30, "last_seen")} | comp count() as Artifacts', "single", width=25, height=180, time=MONTH,
                       subtype="standard", yaxis="Artifacts", funcs=[("seriescolor", "Artifacts", "#4c9aff")]),
                widget("To block", "Malicious or compromised artifacts to block.",
                       f'{ARTS}{recent(30, "last_seen")} | filter aes_action = "block" | comp count() as Artifacts', "single",
                       width=25, height=180, time=MONTH, subtype="standard", yaxis="Artifacts",
                       funcs=[("seriescolor", "Artifacts", "#e5484d")]),
                widget("To review", "Abused or doubtful artifacts to review.",
                       f'{ARTS}{recent(30, "last_seen")} | filter aes_action = "review" | comp count() as Artifacts', "single",
                       width=25, height=180, time=MONTH, subtype="standard", yaxis="Artifacts",
                       funcs=[("seriescolor", "Artifacts", "#f5a524")]),
                widget("AI agents and models", "Reported AI agents, AI models and MCP servers.",
                       f'{ARTS}{recent(30, "last_seen")} | filter artifact_type in ("ai_agent", "ai_model", "mcp_server") '
                       '| comp count() as Artifacts', "single", width=25, height=180, time=MONTH, subtype="standard",
                       yaxis="Artifacts", funcs=[("seriescolor", "Artifacts", "#7b61ff")]),
            ],
            [
                widget("Artifacts by type", "Reported artifacts by type, last 30 days.",
                       f'{ARTS}{recent(30, "last_seen")} | comp count() as Artifacts by artifact_type | sort desc Artifacts',
                       "pie", width=40, height=380, time=MONTH, subtype="full", header="Artifact types", xaxis="artifact_type",
                       yaxis="Artifacts"),
                widget("Artifacts by type and status", "Malicious, compromised or abused, per artifact type.",
                       f'{ARTS}{recent(30, "last_seen")} | comp sum(if(artifact_status = "malicious", 1, 0)) as malicious, '
                       'sum(if(artifact_status = "compromised", 1, 0)) as compromised, '
                       'sum(if(artifact_status = "abused", 1, 0)) as abused by artifact_type',
                       "column", width=60, height=380, time=MONTH, subtype="stacked", header="Status", xaxis="artifact_type",
                       yaxis="malicious,compromised,abused",
                       funcs=[("seriescolor", "malicious", "#e5484d"), ("seriescolor", "compromised", "#f5a524"),
                              ("seriescolor", "abused", "#b07cff")]),
            ],
            [
                widget("Reported artifacts", "Artifacts, versions, status and suggested AES action.",
                       f'{ARTS} | sort desc last_seen | fields last_seen, artifact_type, artifact_name, artifact_version, '
                       'artifact_status, aes_action, purl, incident_category, tb_url',
                       width=100, height=420, time=MONTH),
            ],
            [
                widget("Reported artifacts installed on endpoints (Cortex AES)",
                       "Endpoints where Cortex AES sees an artifact reported by Threat Brief. Requires the Cortex AES (Koi) "
                       "data source (koi_koi_raw).",
                       'dataset = koi_koi_raw | filter source_log_type = "Audit" and type = "extensions" '
                       'and action in ("installed", "uninstalled", "updated") | dedup hostname, marketplace, object_id by desc _time '
                       '| filter action != "uninstalled" | alter koi_join_key = lowercase(concat(coalesce(marketplace, platform), ":", '
                       'if(marketplace in ("vsc", "cursor"), object_name, object_id))) '
                       f'| join type = inner ({ARTS} | filter koi_join_key != null '
                       '| fields koi_join_key, artifact_version, artifact_status, aes_action, tb_url) as tb tb.koi_join_key = koi_join_key '
                       '| filter artifact_version = null or artifact_version = item_version '
                       '| fields _time, hostname, platform, object_name, item_version, artifact_status, aes_action, tb_url',
                       width=100, height=420, time=MONTH * 3),
            ],
        ],
    },
}


def _id(*parts: str) -> str:
    return hashlib.md5("|".join(parts).encode()).hexdigest()  # stable ids across builds


# ------------------------------------------------------------------ drill-downs (click on a widget)
# Format captured from the UI (widget data.drilldown_config). Variables: $x_axis.value / $y_axis.name on charts, $row.<column>
# on tables. The XQL opens in a new tab with the widget time frame. Variables are written WITHOUT quotes: XSIAM substitutes
# them as quoted strings ("$x_axis.value" stays literal, verified on the tenant).
DAY_OF = 'arrayindex(regextract(to_string(edition_date), "^([0-9-]{10})"), 0)'
ART_FIELDS = "| fields edition_date, severity, title, soc_action, tb_url"
IOC_FIELDS = "| fields indicator_type, indicator_value, action, verdict_consensus, tb_ioc_score, campaigns, actors, malware, tb_url"
CVE_FIELDS = "| fields cve_id, products, exploitation_status, kev, kev_due_date, epss_score, risk_score_tb, tb_url"
CLAIM_FIELDS = "| fields claim_date, ransom_group, victim_name, victim_country, victim_sector, tb_url"
ART_FIELDS_A = ("| fields last_seen, artifact_type, artifact_name, artifact_version, artifact_status, aes_action, purl, tb_url")
CLAIMS_Q = f'{NEWS} | filter record_type = "ransom_claim" | dedup item_id by desc ingested_at'
HUNT = ('dataset = xdr_data | filter action_remote_ip = $row.indicator_value or dns_query_name = $row.indicator_value '
        'or action_process_image_sha256 = $row.indicator_value or action_file_sha256 = $row.indicator_value '
        '| fields _time, agent_hostname, event_type, action_remote_ip, dns_query_name, actor_process_image_name, '
        'action_process_image_sha256, action_file_path')


def xql(q: str) -> tuple:
    return ("xql", q)


URL_ROW = ("url", "$row.tb_url")
SEV_DAY = xql(f'{news("article")} | filter {DAY_OF} = $x_axis.value and severity = $y_axis.name {ART_FIELDS}')

DRILLS: dict[tuple[str, str], tuple] = {
    # SecOps
    ("ThreatBrief_SecOps", "IOCs to block"): xql(f'{IOCS} | filter ioc_status = "active" and action = "block" {IOC_FIELDS}'),
    ("ThreatBrief_SecOps", "IOCs to hunt"): xql(f'{IOCS} | filter ioc_status = "active" and action = "hunt" {IOC_FIELDS}'),
    ("ThreatBrief_SecOps", "Exploited CVEs (7 days)"): xql(f'{VULNS}{recent(7, "last_cited_tb")} | filter exploitation_status = "exploited" {CVE_FIELDS}'),
    ("ThreatBrief_SecOps", "CISA KEV overdue"): xql(f'{VULNS} | filter kev = true and kev_overdue = true {CVE_FIELDS}'),
    ("ThreatBrief_SecOps", "New detection rules (7 days)"): xql(f'{DETS} | filter record_type = "rule" and lang = "{LANG}" | dedup rule_id by desc ingested_at{recent(7, "published_at")} | fields published_at, rule_title, rule_format, rule_level, severity, tb_url'),
    ("ThreatBrief_SecOps", "Vigilance level (30 days)"): xql(f'{news("edition")} | filter edition_date = $x_axis.value | fields edition_date, vigilance_level, vigilance_text, tb_url'),
    ("ThreatBrief_SecOps", "News by severity (14 days)"): SEV_DAY,
    ("ThreatBrief_SecOps", "Active IOCs by verdict"): xql(f'{IOCS} | filter ioc_status = "active" and verdict_consensus = $x_axis.value {IOC_FIELDS}'),
    ("ThreatBrief_SecOps", "Active IOCs by type and action"): xql(f'{IOCS} | filter ioc_status = "active" and indicator_type = $x_axis.value {IOC_FIELDS}'),
    ("ThreatBrief_SecOps", "Top CVEs by Threat Brief risk"): xql(f'{VULNS} | filter cve_id = $x_axis.value {CVE_FIELDS}'),
    ("ThreatBrief_SecOps", "Essentials of the latest edition"): URL_ROW,
    ("ThreatBrief_SecOps", "Vigilance today"): URL_ROW,
    ("ThreatBrief_SecOps", "Indicators to block"): xql(HUNT),
    ("ThreatBrief_SecOps", "CISA KEV due dates"): URL_ROW,
    ("ThreatBrief_SecOps", "Articles and SOC actions (latest edition)"): URL_ROW,
    ("ThreatBrief_SecOps", "YARA scan matches, Threat Brief rules (30 days)"): xql(
        'dataset = xdr_data | filter action_file_sha256 = $row.file_sha256 or action_process_image_sha256 = $row.file_sha256 '
        '| fields _time, agent_hostname, event_type, action_file_path, actor_process_image_name, action_process_image_sha256'),
    # Exec
    ("ThreatBrief_Exec", "Critical and high news (7 days)"): xql(f'{news("article")}{recent(7)} | filter severity in ("critical", "high") {ART_FIELDS}'),
    ("ThreatBrief_Exec", "Exploited vulnerabilities (30 days)"): xql(f'{VULNS}{recent(30, "last_cited_tb")} | filter exploitation_status = "exploited" {CVE_FIELDS}'),
    ("ThreatBrief_Exec", "Deadlines within 7 days"): xql(f'{news("exec_deadline")} | dedup event_date, deadline_authority by desc edition_date | filter days_until >= 0 and days_until <= 7 | fields event_date, days_until, deadline_authority, summary, tb_url'),
    ("ThreatBrief_Exec", "Decisions proposed (7 days)"): xql(f'{news("exec_decision")}{recent(7)} | fields edition_date, decision_label, decision_text, tb_url'),
    ("ThreatBrief_Exec", "News by severity (14 days)"): SEV_DAY,
    ("ThreatBrief_Exec", "Threats by domain (30 days)"): xql(f'{news("article")}{recent(30)} | filter domain = $x_axis.value {ART_FIELDS}'),
    ("ThreatBrief_Exec", "Countries targeted (30 days)"): xql(f'{news("article")}{recent(30)} | arrayexpand countries | filter countries = $x_axis.value {ART_FIELDS}'),
    ("ThreatBrief_Exec", "Sectors exposed (30 days)"): xql(f'{news("article")}{recent(30)} | arrayexpand sectors | filter sectors = $x_axis.value {ART_FIELDS}'),
    ("ThreatBrief_Exec", "In 60 seconds (latest letter)"): URL_ROW,
    ("ThreatBrief_Exec", "Decisions to take (latest letter)"): URL_ROW,
    ("ThreatBrief_Exec", "Agenda"): URL_ROW,
    # CTI
    ("ThreatBrief_CTI", "Ransomware claims (7 days)"): xql(f'{CLAIMS_Q}{recent(7)} {CLAIM_FIELDS}'),
    ("ThreatBrief_CTI", "Active ransomware groups (30 days)"): xql(f'{CLAIMS_Q}{recent(30)} | comp count() as Claims by ransom_group | sort desc Claims'),
    ("ThreatBrief_CTI", "Victim countries (30 days)"): xql(f'{CLAIMS_Q}{recent(30)} | filter victim_country != null | comp count() as Claims by victim_country | sort desc Claims'),
    ("ThreatBrief_CTI", "CVEs cited (30 days)"): xql(f'{VULNS}{recent(30, "last_cited_tb")} {CVE_FIELDS}'),
    ("ThreatBrief_CTI", "Ransomware claims per day (30 days)"): xql(f'{CLAIMS_Q} | filter edition_date = $x_axis.value {CLAIM_FIELDS}'),
    ("ThreatBrief_CTI", "Top ransomware groups (30 days)"): xql(f'{CLAIMS_Q}{recent(30)} | filter ransom_group = $x_axis.value {CLAIM_FIELDS}'),
    ("ThreatBrief_CTI", "Claims by victim country (30 days)"): xql(f'{CLAIMS_Q}{recent(30)} | filter victim_country = $x_axis.value {CLAIM_FIELDS}'),
    ("ThreatBrief_CTI", "Claims by victim sector (30 days)"): xql(f'{CLAIMS_Q}{recent(30)} | filter victim_sector = $x_axis.value {CLAIM_FIELDS}'),
    ("ThreatBrief_CTI", "Top ATT&CK techniques (30 days)"): xql(f'{NEWS} | filter lang = "{LANG}" | dedup item_id by desc ingested_at{recent(30)} | arrayexpand attack_techniques | filter attack_techniques = $x_axis.value | fields edition_date, record_type, title, tb_url'),
    ("ThreatBrief_CTI", "Actors and malware"): xql(f'{IOCS} | filter ioc_status = "active" | alter name = arrayconcat(actors, malware) | arrayexpand name | filter name = $x_axis.value {IOC_FIELDS}'),
    ("ThreatBrief_CTI", "Source coverage (30 days)"): xql(f'{news("article")}{recent(30)} | filter primary_source = $x_axis.value | fields edition_date, severity, title, corroborated, source_count, tb_url'),
    ("ThreatBrief_CTI", "Most cited CVEs"): URL_ROW,
    # Agentic & Supply chain
    ("ThreatBrief_Agentic", "Artifacts reported (30 days)"): xql(f'{ARTS}{recent(30, "last_seen")} {ART_FIELDS_A}'),
    ("ThreatBrief_Agentic", "To block"): xql(f'{ARTS}{recent(30, "last_seen")} | filter aes_action = "block" {ART_FIELDS_A}'),
    ("ThreatBrief_Agentic", "To review"): xql(f'{ARTS}{recent(30, "last_seen")} | filter aes_action = "review" {ART_FIELDS_A}'),
    ("ThreatBrief_Agentic", "AI agents and models"): xql(f'{ARTS}{recent(30, "last_seen")} | filter artifact_type in ("ai_agent", "ai_model", "mcp_server") {ART_FIELDS_A}'),
    ("ThreatBrief_Agentic", "Artifacts by type"): xql(f'{ARTS}{recent(30, "last_seen")} | filter artifact_type = $x_axis.value {ART_FIELDS_A}'),
    ("ThreatBrief_Agentic", "Artifacts by type and status"): xql(f'{ARTS}{recent(30, "last_seen")} | filter artifact_type = $x_axis.value and artifact_status = $y_axis.name {ART_FIELDS_A}'),
    ("ThreatBrief_Agentic", "Reported artifacts"): URL_ROW,
    ("ThreatBrief_Agentic", "Reported artifacts installed on endpoints (Cortex AES)"): URL_ROW,
}


def drilldown(d: tuple | None) -> dict | None:
    if not d:
        return None
    if d[0] == "url":
        return {"actionType": "open_custom_url", "actionData": {"url": d[1], "openInNewTab": True}}
    return {"actionType": "open_xql_search", "actionData": {"timeRange": "widget_timeframe", "xqlPhrase": inline(d[1]),
                                                           "timePicker": None, "openInNewTab": True}}


def build() -> list[str]:
    OUT.mkdir(parents=True, exist_ok=True)
    queries, all_dash, all_widgets, drill_queries = [], [], [], []
    for slug, d in DASHBOARDS.items():
        layout, widgets = [], []
        for r, row in enumerate(d["rows"]):
            cells = []
            for c, w in enumerate(row):
                clause, vopts = view(w["kind"], w.get("funcs"), **w["opts"])
                phrase = inline(w["query"]) + clause
                key = f"xql_{int(_id(slug, w['title'])[:11], 16)}"
                data = {"type": "Custom XQL", "width": w["width"], "height": w["height"], "phrase": phrase,
                        "time_frame": {"relativeTime": w["time"]}, "viewOptions": vopts}
                dd = drilldown(DRILLS.get((slug, w["title"])))
                if dd:
                    data["drilldown_config"] = dd
                    drill_queries.append(dd["actionData"].get("xqlPhrase"))
                cells.append({"key": key, "data": data})
                widgets.append({"widget_key": key, "title": w["title"], "creation_time": 1795651200000,
                                "description": w["description"], "data": {"phrase": phrase, "time_frame": data["time_frame"],
                                                                          "viewOptions": vopts}, "support_time_range": True,
                                "additional_info": {"query_tables": [], "query_uses_library": False}})
                queries.append({"dashboard": d["name"], "widget": w["title"], "phrase": phrase})
            layout.append({"id": f"row-{r + 1}", "data": cells})
        gid = _id(slug)
        all_dash.append({"id": gid, "global_id": gid, "name": d["name"],
                         "description": d["description"] + f" (Threat Brief dashboards {VERSION})",
                         "status": "ENABLED", "layout": layout, "default_dashboard_id": 1})
        all_widgets += widgets
    doc = {"dashboards_data": all_dash, "widgets_data": all_widgets, "fromVersion": "8.4.0"}
    (OUT / f"ThreatBrief_Dashboards_{VERSION}.json").write_text(json.dumps(doc, indent=1) + "\n", "utf-8")
    (ROOT / "tools" / "queries.json").write_text(json.dumps(queries, indent=1) + "\n", "utf-8")
    (ROOT / "tools" / "drill_queries.json").write_text(json.dumps([q for q in drill_queries if q], indent=1) + "\n", "utf-8")
    titles = {(slug, w["title"]) for slug, d in DASHBOARDS.items() for row in d["rows"] for w in row}
    missing = set(DRILLS) - titles
    if missing:
        raise SystemExit(f"drill-downs on unknown widgets: {sorted(missing)}")
    return [q["phrase"] for q in queries]


if __name__ == "__main__":
    print(len(build()), "widgets")
