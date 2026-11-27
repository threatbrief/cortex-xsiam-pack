import demistomock as demisto  # noqa: F401
from CommonServerPython import *  # noqa: F401

from typing import Any

""" CONSTANTS """

API_PREFIX = "/api/v1/xsiam"
TYPE_MAP = {
    "ipv4": FeedIndicatorType.IP,
    "ipv6": FeedIndicatorType.IPv6,
    "domain": FeedIndicatorType.Domain,
    "url": FeedIndicatorType.URL,
    "sha256": FeedIndicatorType.File,
    "sha1": FeedIndicatorType.File,
    "md5": FeedIndicatorType.File,
    "email": FeedIndicatorType.Email,
    "cve": FeedIndicatorType.CVE,
}
# Threat Brief action -> DBot score. The analyst decision (block / hunt / info) drives the reputation.
SCORE = {"block": Common.DBotScore.BAD, "hunt": Common.DBotScore.SUSPICIOUS, "info": Common.DBotScore.NONE}

""" CLIENT """


class Client(BaseClient):
    def __init__(self, base_url: str, api_key: str, verify: bool, proxy: bool):
        super().__init__(
            base_url=base_url.rstrip("/") + API_PREFIX,
            verify=verify,
            proxy=proxy,
            headers={"Authorization": f"Bearer {api_key}", "Accept": "application/json"},
        )

    def get_tim(self) -> dict:
        return self._http_request("GET", "/tim")


""" HELPERS """


def build_indicators(raw: list[dict], params: dict) -> list[dict]:
    actions = set(argToList(params.get("actions"))) or {"block", "hunt", "info"}
    feed_tags = argToList(params.get("feedTags"))
    tlp = params.get("tlp_color")
    out: list[dict] = []
    for item in raw:
        itype = TYPE_MAP.get(item.get("type", ""))
        if not itype or item.get("action") not in actions or not item.get("value"):
            continue
        tags = [*feed_tags, f"threatbrief:{item['action']}", *(item.get("campaigns") or []), *(item.get("actors") or []),
                *(item.get("malware") or [])]
        fields: dict[str, Any] = {
            "tags": [t for t in dict.fromkeys(tags) if t],
            "description": item.get("context"),
            "firstseenbysource": item.get("first_seen"),
            "lastseenbysource": item.get("last_seen"),
            "reportedby": item.get("primary_source"),
            "publications": [
                {"source": s.get("name"), "link": s.get("url"), "title": s.get("name")} for s in item.get("sources") or []
            ],
        }
        if tlp:
            fields["trafficlightprotocol"] = tlp
        out.append({
            "value": item["value"],
            "type": itype,
            "score": SCORE.get(item.get("action", ""), Common.DBotScore.NONE),
            "rawJSON": item,
            "fields": {k: v for k, v in fields.items() if v not in (None, [], "")},
        })
    return out


""" COMMANDS """


def test_module(client: Client) -> str:
    client.get_tim()
    return "ok"


def get_indicators_command(client: Client, params: dict, args: dict) -> CommandResults:
    limit = arg_to_number(args.get("limit")) or 10
    indicators = build_indicators(client.get_tim().get("indicators") or [], params)[:limit]
    readable = tableToMarkdown(
        "Threat Brief indicators",
        [{"Value": i["value"], "Type": i["type"], "Action": i["rawJSON"].get("action"),
          "Valid until": i["rawJSON"].get("valid_until"), "Source": i["rawJSON"].get("primary_source")} for i in indicators],
        removeNull=True,
    )
    return CommandResults(readable_output=readable, raw_response=indicators, ignore_auto_extract=True)


def fetch_indicators_command(client: Client, params: dict) -> list[dict]:
    return build_indicators(client.get_tim().get("indicators") or [], params)


""" MAIN """


def main() -> None:  # pragma: no cover
    params = demisto.params()
    command = demisto.command()
    client = Client(
        base_url=params.get("url", "https://tlpclear.fr"),
        api_key=(params.get("credentials") or {}).get("password", ""),
        verify=not argToBoolean(params.get("insecure", False)),
        proxy=argToBoolean(params.get("proxy", False)),
    )
    demisto.debug(f"Command being called is {command}")
    try:
        if command == "test-module":
            return_results(test_module(client))
        elif command == "threatbrief-get-indicators":
            return_results(get_indicators_command(client, params, demisto.args()))
        elif command == "fetch-indicators":
            for chunk in batch(fetch_indicators_command(client, params), batch_size=2000):
                demisto.createIndicators(chunk)
        else:
            raise NotImplementedError(f"Command {command} is not implemented.")
    except Exception as e:
        return_error(f"Failed to execute {command} command.\nError:\n{e}")


if __name__ in ("__main__", "__builtin__", "builtins"):
    main()
