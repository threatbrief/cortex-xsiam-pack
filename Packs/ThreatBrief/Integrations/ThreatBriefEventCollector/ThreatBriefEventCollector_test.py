import pytest

import ThreatBriefEventCollector as tb

BASE = "https://tlpclear.fr/api/v1/xsiam"


@pytest.fixture
def client():
    return tb.Client("https://tlpclear.fr", "tbk_test", verify=True, proxy=False)


def row(i, stream="news"):
    return {"row_id": f"{stream}-{i}", "record_type": "article", "ingested_at": "2026-11-26T06:05:00Z", "edition_date": "2026-11-26"}


def test_to_xsiam_time():
    assert tb.to_xsiam_time("2026-11-26T06:05:12Z") == "2026-11-26T06:05:12.000Z"
    assert tb.to_xsiam_time("2026-11-26T07:05:12+01:00") == "2026-11-26T06:05:12.000Z"
    assert tb.to_xsiam_time(None) is None


def test_add_time_falls_back_to_edition_date():
    rows = tb.add_time([{"edition_date": "2026-11-26"}])
    assert rows[0]["_time"].startswith("2026-11-26T")


def test_test_module(client, requests_mock):
    requests_mock.get(f"{BASE}/schema", json={"version": "1"})
    assert tb.test_module(client) == "ok"
    assert requests_mock.last_request.headers["Authorization"] == "Bearer tbk_test"


def test_fetch_stream_pages_until_drained(client, requests_mock):
    requests_mock.get(
        f"{BASE}/news",
        [
            {"json": {"data": [row(1), row(2)], "next_cursor": "c1", "has_more": True}},
            {"json": {"data": [row(3)], "next_cursor": "c2", "has_more": False}},
        ],
    )
    rows, cursor = tb.fetch_stream(client, "news", None, "2026-10-27T00:00:00Z", 100)
    assert [r["row_id"] for r in rows] == ["news-1", "news-2", "news-3"]
    assert cursor == "c2"
    first, second = requests_mock.request_history
    assert "since=" in first.url and "cursor" not in first.url
    assert "cursor=c1" in second.url and "since" not in second.url
    assert all(r["_time"] == "2026-11-26T06:05:00.000Z" for r in rows)


def test_fetch_stream_respects_max_rows(client, requests_mock):
    requests_mock.get(f"{BASE}/iocs", json={"data": [row(i, "iocs") for i in range(5)], "next_cursor": "c5", "has_more": True})
    rows, cursor = tb.fetch_stream(client, "iocs", "c0", None, 5)
    assert len(rows) == 5 and cursor == "c5"
    assert requests_mock.call_count == 1
    assert "limit=5" in requests_mock.last_request.url


def test_fetch_stream_empty_keeps_cursor(client, requests_mock):
    requests_mock.get(f"{BASE}/vulns", json={"data": [], "next_cursor": None, "has_more": False})
    rows, cursor = tb.fetch_stream(client, "vulns", "c9", None, 100)
    assert rows == [] and cursor == "c9"


def test_fetch_events_one_cursor_per_stream(client, requests_mock):
    requests_mock.get(f"{BASE}/news", json={"data": [row(1)], "next_cursor": "n1", "has_more": False})
    requests_mock.get(f"{BASE}/iocs", json={"data": [], "next_cursor": None, "has_more": False})
    collected, next_run = tb.fetch_events(client, {"iocs_cursor": "i0"}, {"streams": "news,iocs"})
    assert len(collected["news"]) == 1 and collected["iocs"] == []
    assert next_run == {"news_cursor": "n1", "iocs_cursor": "i0"}


def test_send_streams_routes_each_stream_to_its_dataset(mocker):
    send = mocker.patch.object(tb, "send_events_to_xsiam")
    tb.send_streams({"news": [row(1)], "iocs": [], "detections": [row(2, "detections")]})
    products = [c.kwargs["product"] for c in send.call_args_list]
    assert products == ["news", "detections"]
    assert all(c.kwargs["vendor"] == "threatbrief" for c in send.call_args_list)


def test_get_events_rejects_unknown_stream(client):
    with pytest.raises(tb.DemistoException):
        tb.get_events_command(client, {"stream": "foo"}, {})
