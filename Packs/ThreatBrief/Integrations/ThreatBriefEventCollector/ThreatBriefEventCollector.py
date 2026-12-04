import demistomock as demisto  # noqa: F401
from CommonServerPython import *  # noqa: F401

from datetime import datetime, timedelta, timezone
from typing import Any

""" CONSTANTS """

VENDOR = "threatbrief"
API_PREFIX = "/api/v1/xsiam"
DATE_FORMAT = "%Y-%m-%dT%H:%M:%S.000Z"
PAGE_SIZE = 1000
DEFAULT_MAX_PER_STREAM = 5000
DEFAULT_FIRST_FETCH_DAYS = 30

# stream name -> XSIAM product. Dataset name is <vendor>_<product>_raw.
STREAMS = {
    "news": "news",
    "vulns": "vulns",
    "iocs": "iocs",
    "artifacts": "artifacts",
    "detections": "detections",
}

""" CLIENT """


class Client(BaseClient):
    """Thin client for the Threat Brief XSIAM API (tlpclear.fr)."""

    def __init__(self, base_url: str, api_key: str, verify: bool, proxy: bool):
        super().__init__(
            base_url=base_url.rstrip("/") + API_PREFIX,
            verify=verify,
            proxy=proxy,
            headers={"Authorization": f"Bearer {api_key}", "Accept": "application/json"},
        )

    def get_schema(self) -> dict:
        return self._http_request("GET", "/schema")

    def get_page(self, stream: str, cursor: str | None, since: str | None, limit: int) -> dict:
        params: dict[str, Any] = {"limit": limit}
        if cursor:
            params["cursor"] = cursor
        elif since:
            params["since"] = since
        return self._http_request("GET", f"/{stream}", params=params)


""" HELPERS """


def first_fetch_since(days: int) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")


def to_xsiam_time(value: str | None) -> str | None:
    """Converts an ISO 8601 timestamp to the format XSIAM expects in _time."""
    if not value:
        return None
    parsed = arg_to_datetime(value)
    if not parsed:
        return None
    if parsed.tzinfo is None:  # the API sends UTC; never let the container time zone shift it
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).strftime(DATE_FORMAT)


def add_time(rows: list[dict]) -> list[dict]:
    """_time is the server write time of the row (ingested_at), so refreshed rows land in recent time windows."""
    for row in rows:
        row["_time"] = to_xsiam_time(row.get("ingested_at")) or to_xsiam_time(row.get("edition_date"))
    return rows


def fetch_stream(client: Client, stream: str, cursor: str | None, since: str | None, max_rows: int) -> tuple[list[dict], str | None]:
    """Pages through one stream until it is drained or max_rows is reached. Returns rows and the next cursor."""
    rows: list[dict] = []
    while len(rows) < max_rows:
        page = client.get_page(stream, cursor, since, min(PAGE_SIZE, max_rows - len(rows)))
        data = page.get("data") or []
        rows.extend(data)
        next_cursor = page.get("next_cursor")
        if next_cursor:
            cursor = next_cursor
        if not data or not page.get("has_more"):
            break
    return add_time(rows), cursor


""" COMMANDS """


def test_module(client: Client) -> str:
    client.get_schema()
    return "ok"


def get_events_command(client: Client, args: dict, params: dict) -> tuple[list[dict], CommandResults]:
    stream = args.get("stream", "news")
    if stream not in STREAMS:
        raise DemistoException(f"Unknown stream {stream}. Valid values: {', '.join(STREAMS)}.")
    limit = arg_to_number(args.get("limit")) or 10
    since = first_fetch_since(arg_to_number(params.get("first_fetch_days")) or DEFAULT_FIRST_FETCH_DAYS)
    rows, _ = fetch_stream(client, stream, None, since, limit)
    readable = tableToMarkdown(
        f"Threat Brief {stream}",
        rows,
        headers=["_time", "record_type", "edition_date", "severity", "title", "tb_url"],
        removeNull=True,
    )
    return rows, CommandResults(readable_output=readable, raw_response=rows)


def fetch_events(client: Client, last_run: dict, params: dict) -> tuple[dict[str, list[dict]], dict]:
    """Returns rows per stream and the next last_run. One cursor per stream."""
    streams = argToList(params.get("streams")) or list(STREAMS)
    max_rows = arg_to_number(params.get("max_fetch")) or DEFAULT_MAX_PER_STREAM
    since = first_fetch_since(arg_to_number(params.get("first_fetch_days")) or DEFAULT_FIRST_FETCH_DAYS)
    next_run = dict(last_run)
    collected: dict[str, list[dict]] = {}
    for stream in streams:
        if stream not in STREAMS:
            demisto.debug(f"Skipping unknown stream {stream}")
            continue
        cursor = last_run.get(f"{stream}_cursor")
        rows, new_cursor = fetch_stream(client, stream, cursor, since, max_rows)
        collected[stream] = rows
        if new_cursor:
            next_run[f"{stream}_cursor"] = new_cursor
        demisto.debug(f"{stream}: {len(rows)} rows, cursor {'advanced' if new_cursor != cursor else 'unchanged'}")
    return collected, next_run


def send_streams(collected: dict[str, list[dict]]) -> None:
    for stream, rows in collected.items():
        if rows:
            send_events_to_xsiam(events=rows, vendor=VENDOR, product=STREAMS[stream])


""" MAIN """


def main() -> None:  # pragma: no cover
    params = demisto.params()
    args = demisto.args()
    command = demisto.command()
    api_key = (params.get("credentials") or {}).get("password", "")
    client = Client(
        base_url=params.get("url", "https://tlpclear.fr"),
        api_key=api_key,
        verify=not argToBoolean(params.get("insecure", False)),
        proxy=argToBoolean(params.get("proxy", False)),
    )
    demisto.debug(f"Command being called is {command}")
    try:
        if command == "test-module":
            return_results(test_module(client))
        elif command == "threatbrief-get-events":
            rows, results = get_events_command(client, args, params)
            if argToBoolean(args.get("should_push_events", False)):
                send_streams({args.get("stream", "news"): rows})
            return_results(results)
        elif command == "threatbrief-collect":
            # same collection as fetch-events, for a tenant where the platform does not schedule the collector (Cortex XDR):
            # run by the job Threat Brief - Data Collection. Its cursors live in the integration context, apart from fetch-events.
            ctx = demisto.getIntegrationContext() or {}
            collected, next_run = fetch_events(client, ctx.get("collect") or {}, params)
            send_streams(collected)
            demisto.setIntegrationContext(dict(ctx, collect=next_run))  # only after the rows are sent
            counts = {stream: len(rows) for stream, rows in collected.items()}
            return_results(CommandResults(
                readable_output="### Threat Brief data collection\n" + (", ".join(f"{s}: {n}" for s, n in counts.items()) or "nothing new"),
                outputs_prefix="ThreatBrief.Collect", outputs=counts))
        elif command == "fetch-events":
            collected, next_run = fetch_events(client, demisto.getLastRun() or {}, params)
            send_streams(collected)
            demisto.setLastRun(next_run)  # only after send_events_to_xsiam
        else:
            raise NotImplementedError(f"Command {command} is not implemented.")
    except Exception as e:
        return_error(f"Failed to execute {command} command.\nError:\n{e}")


if __name__ in ("__main__", "__builtin__", "builtins"):
    main()
