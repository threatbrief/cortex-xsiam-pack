import demistomock as demisto  # noqa: F401
from CommonServerPython import *  # noqa: F401

from typing import Any

"""Threat Brief reputation commands (ip, domain, url, file, email, cve).

Answers from the Threat Intel Management of the tenant only: the indicators imported by the Threat Brief Feed. No
value searched by the analyst leaves the tenant and no call is made to tlpclear.fr.
"""

FEED_BRAND = "Threat Brief Feed"
VENDOR = "Threat Brief"
SITE = "https://tlpclear.fr"
SCORE = {"block": Common.DBotScore.BAD, "hunt": Common.DBotScore.SUSPICIOUS, "info": Common.DBotScore.NONE}
ACTION_LABEL = {"block": "block (high confidence, to block)", "hunt": "hunt (to search for)", "info": "info (context only)"}
HASH_FIELD = {32: "md5", 40: "sha1", 64: "sha256", 128: "sha512"}


""" LOOKUP """


def _quote(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"')


def find_feed_entry(value: str) -> dict | None:
    """The Threat Brief Feed view of an indicator: its own fields (current tags), not the merged ones."""
    res = demisto.searchIndicators(query=f'value:"{_quote(value)}"', size=10) or {}
    for ioc in res.get("iocs") or []:
        if str(ioc.get("value", "")).lower() != value.lower():
            continue
        for mod in (ioc.get("moduleToFeedMap") or {}).values():
            if mod.get("sourceBrand") == FEED_BRAND and not mod.get("isEnrichment"):
                return {"ioc": ioc, "fields": mod.get("fields") or {}}
    return None


def action_of(tags: list) -> str | None:
    acts = [t.split(":", 1)[1] for t in tags or [] if isinstance(t, str) and t.startswith("threatbrief:")]
    for a in ("block", "hunt", "info"):  # strongest first if several are present
        if a in acts:
            return a
    return None


def tb_context(value: str, itype: str, entry: dict | None) -> dict:
    if not entry:
        return {"Value": value, "Type": itype, "Found": False}
    f = entry["fields"]
    tags = f.get("tags") or []
    action = action_of(tags)
    return {
        "Value": value,
        "Type": itype,
        "Found": True,
        "Action": action,
        "Score": SCORE.get(action or "", Common.DBotScore.NONE),
        "Description": f.get("description"),
        "Context": [t for t in tags if not str(t).startswith("threatbrief:")],
        "Sources": [{"Name": p.get("source"), "URL": p.get("link")} for p in f.get("publications") or []],
        "FirstSeen": f.get("firstseenbysource"),
        "LastSeen": f.get("lastseenbysource"),
        "TLP": f.get("trafficlightprotocol"),
        "Expiration": entry["ioc"].get("expiration"),
    }


def dbot(value: str, dtype: str, ctx: dict, reliability: str) -> Common.DBotScore:
    score = ctx.get("Score", Common.DBotScore.NONE) if ctx["Found"] else Common.DBotScore.NONE
    return Common.DBotScore(
        indicator=value,
        indicator_type=dtype,
        integration_name=VENDOR,
        score=score,
        reliability=reliability,
        malicious_description=(ctx.get("Description") or "Threat Brief: block") if score == Common.DBotScore.BAD else None,
    )


def readable(title: str, ctx: dict) -> str:
    if not ctx["Found"]:
        return f"### {title}\n{ctx['Value']} is not a Threat Brief indicator (Threat Brief Feed, active indicators)."
    sources = ", ".join(f"[{s['Name']}]({s['URL']})" if s.get("URL") else str(s.get("Name")) for s in ctx["Sources"])
    row = {
        "Value": ctx["Value"],
        "Action": ACTION_LABEL.get(ctx.get("Action") or "", ctx.get("Action")),
        "Context": ctx.get("Description"),
        "Campaigns, actors, malware": ", ".join(map(str, ctx["Context"])),
        "Sources": sources,
        "First seen": ctx.get("FirstSeen"),
        "Expires": str(ctx.get("Expiration") or "")[:10] or None,
    }
    return tableToMarkdown(title, row, headers=list(row), removeNull=True) + f"\nMore on {SITE}"


""" COMMANDS """

KINDS: dict[str, dict[str, Any]] = {
    "ip": {"arg": "ip", "type": "IP", "dbot": DBotScoreType.IP},
    "domain": {"arg": "domain", "type": "Domain", "dbot": DBotScoreType.DOMAIN},
    "url": {"arg": "url", "type": "URL", "dbot": DBotScoreType.URL},
    "file": {"arg": "file", "type": "File", "dbot": DBotScoreType.FILE},
    "email": {"arg": "email", "type": "Email", "dbot": DBotScoreType.EMAIL},
    "cve": {"arg": "cve", "type": "CVE", "dbot": DBotScoreType.CVE},
}


def indicator_object(kind: str, value: str, score: Common.DBotScore, ctx: dict):
    desc = ctx.get("Description")
    if kind == "ip":
        return Common.IP(ip=value, dbot_score=score)
    if kind == "domain":
        return Common.Domain(domain=value, dbot_score=score)
    if kind == "url":
        return Common.URL(url=value, dbot_score=score)
    if kind == "email":
        return Common.EMAIL(address=value, dbot_score=score, description=desc)
    if kind == "file":
        return Common.File(dbot_score=score, **{HASH_FIELD.get(len(value), "sha256"): value})
    return Common.CVE(id=value, cvss=None, published=None, modified=None, description=desc or "", dbot_score=score)


def reputation_command(kind: str, args: dict, params: dict) -> list[CommandResults]:
    spec = KINDS[kind]
    reliability = params.get("integrationReliability") or DBotScoreReliability.C
    values = argToList(args.get(spec["arg"]))
    if not values:
        raise ValueError(f"argument {spec['arg']} is required")
    results = []
    for value in values:
        value = value.strip()
        ctx = tb_context(value, spec["type"], find_feed_entry(value))
        score = dbot(value, spec["dbot"], ctx, reliability)
        results.append(CommandResults(
            outputs_prefix="ThreatBrief.Indicator",
            outputs_key_field="Value",
            outputs=ctx,
            indicator=indicator_object(kind, value, score, ctx),
            readable_output=readable(f"Threat Brief - {value}", ctx),
            raw_response=ctx,
            # The readable output carries tlpclear.fr and source article links: without this the platform extracts them
            # as indicators and they inherit the verdict of the entry (tlpclear.fr showed up as Malicious).
            ignore_auto_extract=True,
        ))
    return results


def test_module() -> str:
    demisto.searchIndicators(query=f'sourceBrands:"{FEED_BRAND}"', size=1)
    return "ok"


""" MAIN """


def main() -> None:  # pragma: no cover
    command = demisto.command()
    demisto.debug(f"Command being called is {command}")
    try:
        if command == "test-module":
            return_results(test_module())
        elif command in KINDS:
            return_results(reputation_command(command, demisto.args(), demisto.params()))
        else:
            raise NotImplementedError(f"Command {command} is not implemented.")
    except Exception as e:
        return_error(f"Failed to execute {command} command.\nError:\n{e}")


if __name__ in ("__main__", "__builtin__", "builtins"):
    main()
