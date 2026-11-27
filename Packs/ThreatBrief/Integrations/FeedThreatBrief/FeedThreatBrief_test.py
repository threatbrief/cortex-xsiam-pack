import FeedThreatBrief as feed
from CommonServerPython import Common, FeedIndicatorType

TIM = {"count": 3, "indicators": [
    {"value": "15.204.59.70", "type": "ipv4", "action": "block", "campaigns": ["PAN-OS"], "actors": [], "malware": [],
     "context": "c2", "first_seen": "2026-11-26", "last_seen": "2026-11-26", "valid_until": "2026-12-10",
     "primary_source": "Ampcus", "sources": [{"name": "Ampcus", "url": "https://example.org/a"}]},
    {"value": "evil.example", "type": "domain", "action": "info", "campaigns": [], "actors": ["APT28"], "malware": []},
    {"value": "left-pad", "type": "package", "action": "hunt"},
]}


def client():
    return feed.Client("https://tlpclear.fr", "tbk_test", verify=True, proxy=False)


def test_build_indicators_maps_type_score_tags():
    out = feed.build_indicators(TIM["indicators"], {"actions": "block,hunt,info", "tlp_color": "WHITE", "feedTags": "tb"})
    assert [i["value"] for i in out] == ["15.204.59.70", "evil.example"]  # packages are not TIM types
    ip = out[0]
    assert ip["type"] == FeedIndicatorType.IP and ip["score"] == Common.DBotScore.BAD
    assert ip["fields"]["tags"] == ["tb", "threatbrief:block", "PAN-OS"]
    assert ip["fields"]["trafficlightprotocol"] == "WHITE"
    assert ip["fields"]["publications"][0]["link"] == "https://example.org/a"
    assert out[1]["score"] == Common.DBotScore.NONE


def test_actions_filter_default_param():
    out = feed.build_indicators(TIM["indicators"], {"actions": "block,hunt"})
    assert [i["value"] for i in out] == ["15.204.59.70"]


def test_fetch_and_test_module(requests_mock):
    requests_mock.get("https://tlpclear.fr/api/v1/xsiam/tim", json=TIM)
    assert feed.test_module(client()) == "ok"
    assert requests_mock.last_request.headers["Authorization"] == "Bearer tbk_test"
    assert len(feed.fetch_indicators_command(client(), {"actions": "block,hunt,info"})) == 2
    res = feed.get_indicators_command(client(), {}, {"limit": "1"})
    assert len(res.raw_response) == 1
