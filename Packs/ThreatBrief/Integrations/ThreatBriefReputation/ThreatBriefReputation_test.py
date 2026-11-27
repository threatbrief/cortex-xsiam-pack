import demistomock as demisto
import ThreatBriefReputation as rep
from CommonServerPython import Common

FEED = {
    "value": "static-js.com",
    "expiration": "2026-12-11T10:50:14Z",
    "moduleToFeedMap": {
        "enrich": {"sourceBrand": "ThreatBriefReputation", "isEnrichment": True, "fields": {"tags": ["threatbrief:info"]}},
        "m1": {"sourceBrand": "Threat Brief Feed", "isEnrichment": False, "fields": {
            "tags": ["threatbrief:block", "Gambit retail card-theft operator"],
            "description": "Skimmer host",
            "publications": [{"source": "Gambit Security", "link": "https://gambit.security/x", "title": "Gambit Security"}],
            "trafficlightprotocol": "WHITE"}},
    },
}


def search(iocs):
    return lambda **kw: {"iocs": iocs, "total": len(iocs)}


def test_known_block_domain(mocker):
    mocker.patch.object(demisto, "searchIndicators", side_effect=search([FEED]))
    res = rep.reputation_command("domain", {"domain": "Static-JS.com"}, {"integrationReliability": "C - Fairly reliable"})
    out = res[0].outputs
    assert out["Found"] and out["Action"] == "block" and out["Score"] == Common.DBotScore.BAD
    assert out["Sources"] == [{"Name": "Gambit Security", "URL": "https://gambit.security/x"}]
    assert out["Context"] == ["Gambit retail card-theft operator"]
    assert res[0].indicator.dbot_score.score == Common.DBotScore.BAD
    assert res[0].indicator.dbot_score.integration_name == "Threat Brief"
    assert "Gambit Security" in res[0].readable_output
    assert res[0].ignore_auto_extract  # links in the output must never become indicators


def test_unknown_value_scores_none(mocker):
    mocker.patch.object(demisto, "searchIndicators", side_effect=search([]))
    res = rep.reputation_command("ip", {"ip": "1.2.3.4,5.6.7.8"}, {})
    assert len(res) == 2 and not res[0].outputs["Found"]
    assert res[0].indicator.dbot_score.score == Common.DBotScore.NONE
    assert "not a Threat Brief indicator" in res[0].readable_output


def test_other_source_only_is_unknown(mocker):
    other = {"value": "x.example", "moduleToFeedMap": {"m": {"sourceBrand": "VirusTotal", "fields": {"tags": ["threatbrief:block"]}}}}
    mocker.patch.object(demisto, "searchIndicators", side_effect=search([other]))
    assert not rep.reputation_command("domain", {"domain": "x.example"}, {})[0].outputs["Found"]


def test_strongest_action_and_hash_field(mocker):
    assert rep.action_of(["threatbrief:hunt", "threatbrief:block"]) == "block"
    mocker.patch.object(demisto, "searchIndicators", side_effect=search([]))
    res = rep.reputation_command("file", {"file": "a" * 32}, {})
    assert res[0].indicator.md5 == "a" * 32


def test_query_escapes_quotes(mocker):
    m = mocker.patch.object(demisto, "searchIndicators", return_value={"iocs": []})
    rep.find_feed_entry('a"b')
    assert m.call_args.kwargs["query"] == 'value:"a\\"b"'
