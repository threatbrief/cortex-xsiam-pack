import json
import re

import pytest

import ThreatBriefDetectionManager as dm


class FakeTB:
    def __init__(self, rules):
        self._rules = rules

    def rules(self, days):
        return dict({"rules": self._rules, "dashboards_version": "1.1.0", "yara": getattr(self, "yara", [])}, **getattr(self, "pack", {}))


class FakeX:
    def __init__(self):
        self.cr, self.bioc, self.lib, self.next_id = {}, {}, {}, 100
        self.bioc_reject = set()

    def correlations(self):
        return [dict(v) for v in self.cr.values()]

    def biocs(self):
        return [dict(v) for v in self.bioc.values()]

    def insert_correlations(self, rules):
        for r in rules:
            assert set(r) == set(dm.CR_FIELDS)  # the API wants every field
            rid = r["rule_id"] or self._id()
            self.cr[rid] = dict(r, rule_id=rid)
        return {"errors": []}

    def delete_correlation(self, rid):
        self.cr.pop(rid)

    def insert_biocs(self, biocs):
        errs = []
        for b in biocs:
            if b["name"] in self.bioc_reject:
                errs.append({"status": "invalid XQL"})
                continue
            assert "rule_id" not in b and b["status"] == "disabled"
            self.bioc[b["name"]] = dict(b, rule_id=self._id())
        return {"errors": errs}

    def delete_bioc(self, name):
        self.bioc.pop(name)

    def dataset_exists(self, name):
        return name != "absent_raw" and name not in getattr(self, "gone", ())

    def library(self):
        return [{"name": n, "query_text": q} for n, q in self.lib.items()]

    def library_upsert(self, qs):
        self.writes = getattr(self, "writes", 0) + len(qs)
        assert len(qs) <= dm.LIBRARY_BATCH
        self.lib.update({q["xql_query_name"]: q["xql_query"] for q in qs})
        return {"reply": {"errors": []}}

    def library_delete(self, names):
        for n in names:
            self.lib.pop(n)

    def _id(self):
        self.next_id += 1
        return self.next_id

    # YARA: mimics what the tenant does (one stored rule per name, text rewritten, a duplicate name fails the whole call)
    def yara_rules(self):
        return [dict(v) for v in getattr(self, "yara", {}).values()]

    def yara_insert(self, contents):
        self.yara = getattr(self, "yara", {})
        self.yara_calls = getattr(self, "yara_calls", 0) + 1
        found = [(n, t) for c in contents for n, t in dm.yara_split(c)[1]]
        dup = [n for n, _ in found if n in self.yara]
        if dup:
            return {"added": [], "dropped": [], "error": "Duplicate rule names: " + ", ".join(dup)}
        bad = [n for n, t in found if "INVALID" in t]
        if bad and len(found) == len(bad):
            return {"added": [], "dropped": [], "error": f"{len(bad)} rule(s) failed validation"}
        for n, t in found:
            if n not in bad:  # stored text: tabs, no blank line, spaces inside parentheses
                stored = "\n".join("\t" + ln.strip() for ln in t.splitlines() if ln.strip()).replace("(0)", "( 0 )")
                self.yara[n] = {"id": f"y{self._id()}", "name": n, "rule_content": stored, "origin": "public_api"}
        return {"added": [n for n, _ in found if n not in bad], "dropped": bad, "error": ""}

    def yara_delete(self, ids):
        for n in [n for n, v in self.yara.items() if v["id"] in ids]:
            self.yara.pop(n)
        return {"status": "SUCCESS", "deleted_count": len(ids), "failed_deletions": []}


def rule(uuid, target="correlation", q='dataset = x | filter a = "b"', title="Rule", level="high"):
    return {"uuid": uuid, "title": title, "description": "d", "level": level, "xsiam_severity": "SEV_040_HIGH",
            "bioc_severity": "SEV_040_HIGH", "attack": ["T1059"], "target": target, "query": q, "tb_url": "https://tlpclear.fr/x",
            "false_positives": []}


U1, U2, U3 = "11111111-1111-1111-1111-111111111111", "22222222-2222-2222-2222-222222222222", "33333333-3333-3333-3333-333333333333"
P = {"daily_days": "30", "sync_bioc": "true", "sync_library": "true"}


def test_sync_creates_disabled_and_is_idempotent():
    x = FakeX()
    tb = FakeTB([rule(U1), rule(U2, "bioc", "dataset = xdr_data\n| filter a = \"x\"")])
    rep = dm.sync(tb, x, P, dry_run=False)
    assert len(x.cr) == len(dm.CORE_RULES) + 1 and len(x.bioc) == 1
    assert all(not r["is_enabled"] for r in x.cr.values()) and all(b["status"] == "disabled" for b in x.bioc.values())
    assert all(dm.parse_marker(r["description"]) for r in x.cr.values())
    assert len(x.lib) == len(dm.CORE_RULES) + 2
    rep2 = dm.sync(tb, x, P, dry_run=False)
    assert not rep2["created"] and not rep2["updated"] and not rep2["deleted"]


def test_sync_never_touches_enabled_or_modified_and_handles_retired():
    x = FakeX()
    dm.sync(FakeTB([rule(U1), rule(U2), rule(U3, "bioc", "dataset = xdr_data\n| filter a = \"y\"")]), x, P, False)
    r1 = next(r for r in x.cr.values() if U1[:8] in r["name"])
    r1["is_enabled"] = True  # an analyst enabled U1
    r2 = next(r for r in x.cr.values() if U2[:8] in r["name"])
    r2["xql_query"] += " | filter z = 1"  # and edited U2
    foreign = {"rule_id": 1, "name": "Customer rule", "description": "mine", "is_enabled": True, "xql_query": "dataset = y"}
    x.cr[1] = foreign
    rep = dm.sync(FakeTB([rule(U1, q='dataset = x | filter a = "c"'), rule(U2, q='dataset = x | filter a = "d"')]), x, P, False)
    assert ("correlation", r1["name"]) in rep["update_available"] and x.cr[r1["rule_id"]]["is_enabled"] is True
    assert x.cr[r1["rule_id"]]["xql_query"] == 'dataset = x | filter a = "b"'  # enabled: untouched
    assert ("correlation", r2["name"]) in rep["modified_locally"]
    assert not x.bioc and ("bioc", dm.tb_name("Rule", U3)) in rep["deleted"]  # retired and disabled: removed
    assert x.cr[1] == foreign  # objects without the marker are never touched
    # retired while enabled: disabled, not deleted
    rep = dm.sync(FakeTB([]), x, P, False)
    assert ("correlation", r1["name"]) in rep["disabled_retired"] and x.cr[r1["rule_id"]]["is_enabled"] is False


def test_bioc_rejected_falls_back_to_correlation_and_dry_run():
    x = FakeX()
    b = rule(U2, "bioc", "dataset = xdr_data\n| filter a = \"x\"")
    x.bioc_reject.add(dm.tb_name("Rule", U2))
    rep = dm.sync(FakeTB([b]), x, P, False)
    assert rep["fallback_to_correlation"] and any(U2[:8] in r["name"] for r in x.cr.values())
    y = FakeX()
    dm.sync(FakeTB([rule(U1)]), y, P, dry_run=True)
    assert not y.cr and not y.bioc and not y.lib


def test_update_of_disabled_bioc_recreates_it():
    x = FakeX()
    dm.sync(FakeTB([rule(U2, "bioc", "dataset = xdr_data\n| filter a = \"x\"")]), x, P, False)
    old = list(x.bioc.values())[0]["rule_id"]
    rep = dm.sync(FakeTB([rule(U2, "bioc", "dataset = xdr_data\n| filter a = \"z\"")]), x, P, False)
    new = list(x.bioc.values())[0]
    assert rep["updated"] and new["rule_id"] != old and new["indicator"].endswith('"z"')


def test_rule_waits_for_missing_dataset():
    x = FakeX()
    r = rule(U1, q='datamodel dataset = absent_raw | filter xdm.event.outcome = XDM_CONST.OUTCOME_FAILED')
    rep = dm.sync(FakeTB([r]), x, P, False)
    assert rep["waiting_for_data_source"] == [dm.tb_name("Rule", U1) + ": absent_raw"]
    assert not any(U1[:8] in c["name"] for c in x.cr.values()) and not rep["errors"]
    assert dm.query_datasets('dataset in (a_raw, b_raw) | join (dataset = c_raw) as c c.x = x') == ["a_raw", "b_raw", "c_raw"]


def test_correlation_switches_to_bioc_only_when_safe():
    x = FakeX()
    q_cr = 'config case_sensitive = false | dataset = xdr_data | filter a = "X"'
    dm.sync(FakeTB([rule(U1, q=q_cr), rule(U2, q=q_cr), rule(U3, q=q_cr)]), x, P, dry_run=False)
    assert len(x.cr) == 3 + len(dm.CORE_RULES) and not x.bioc
    enabled = next(r for r in x.cr.values() if "(22222222)" in r["name"])
    enabled["is_enabled"] = True
    modified = next(r for r in x.cr.values() if "(33333333)" in r["name"])
    modified["xql_query"] += " | limit 1"
    q_b = 'dataset = xdr_data\n| filter lowercase(a) = "x"'
    rep = dm.sync(FakeTB([rule(U1, "bioc", q_b), rule(U2, "bioc", q_b), rule(U3, "bioc", q_b)]), x, P, dry_run=False)
    names = " ".join(x.bioc)
    assert "(11111111)" in names and "(22222222)" not in names and "(33333333)" not in names
    assert not any("(11111111)" in r["name"] for r in x.cr.values())  # the disabled CR was replaced
    assert any("now delivered as a bioc" in n for _k, n in rep["update_available"])
    assert any("(33333333)" in n for _k, n in rep["modified_locally"])


def test_refused_bioc_fallback_is_stable():
    x = FakeX()
    q_b = 'dataset = xdr_data\n| filter a = "x"'
    name = dm.tb_name("Rule", U1)
    x.bioc_reject.add(name)
    dm.sync(FakeTB([rule(U1, "bioc", q_b)]), x, P, dry_run=False)
    assert any("(11111111)" in r["name"] for r in x.cr.values()) and not x.bioc
    rep = dm.sync(FakeTB([rule(U1, "bioc", q_b)]), x, P, dry_run=False)  # no churn on the next run
    assert not rep["created"] and not rep["deleted"] and not rep["fallback_to_correlation"]


def test_retired_rule_edited_by_analyst_is_kept():
    x = FakeX()
    q3 = 'dataset = xdr_data\n| filter a = "y"'
    dm.sync(FakeTB([rule(U1), rule(U2), rule(U3, "bioc", q3)]), x, P, False)
    r1 = next(r for r in x.cr.values() if U1[:8] in r["name"])
    r1.update(is_enabled=True, xql_query=r1["xql_query"] + " | filter z = 1")  # enabled and edited
    r2 = next(r for r in x.cr.values() if U2[:8] in r["name"])
    r2["xql_query"] += " | filter z = 2"  # disabled but edited
    b3 = next(iter(x.bioc.values()))
    b3["indicator"] = q3 + "\n| filter w = 1"  # BIOC edited
    rep = dm.sync(FakeTB([]), x, P, False)  # all three retired upstream
    assert x.cr[r1["rule_id"]]["is_enabled"] is True and r2["rule_id"] in x.cr and b3["name"] in x.bioc
    names = [n for _, n in rep["modified_locally"]]
    assert all(any(r["name"] in n for n in names) for r in (r1, r2, b3))
    assert not any(r1["name"] == n for _, n in rep["disabled_retired"])


M3 = {"techniques": ["T1059.004 - Command and Scripting Interpreter: Unix Shell"], "tactics": ["TA0002 - Execution"],
      "defs": {"TA0002 - Execution": ["T1059.004 - Command and Scripting Interpreter: Unix Shell"]}}


def test_new_rules_carry_mitre():
    x = FakeX()
    q3 = 'dataset = xdr_data\n| filter a = "y"'
    dm.sync(FakeTB([dict(rule(U1), mitre=M3), dict(rule(U3, "bioc", q3), mitre=M3)]), x, P, False)
    cr = next(r for r in x.cr.values() if U1[:8] in r["name"])
    assert cr["mitre_defs"] == M3["defs"]
    b = next(iter(x.bioc.values()))
    assert b["mitre_technique_id_and_name"] == M3["techniques"] and b["mitre_tactic_id_and_name"] == M3["tactics"]
    core = next(r for r in x.cr.values() if "DNS query" in r["name"])
    assert core["mitre_defs"] == {"TA0011 - Command and Control": ["T1071.004 - Application Layer Protocol: DNS"]}


def test_backfill_mitre_on_existing_rules():
    x = FakeX()
    q3, q4 = 'dataset = xdr_data\n| filter a = "y"', 'dataset = xdr_data\n| filter b = "z"'
    U4 = "44444444-4444-4444-4444-444444444444"
    old = [rule(U1), rule(U2), rule(U3, "bioc", q3), rule(U4, "bioc", q4)]
    dm.sync(FakeTB(old), x, P, False)  # created before 1.2.2: no MITRE
    r1 = next(r for r in x.cr.values() if U1[:8] in r["name"])
    r2 = next(r for r in x.cr.values() if U2[:8] in r["name"])
    r1["is_enabled"] = True  # enabled by an analyst
    r2["mitre_defs"] = {"TA0040 - Impact": ["T1485 - Data Destruction"]}  # chosen by an analyst: kept
    b4 = next(b for b in x.bioc.values() if U4[:8] in b["name"])
    b4["status"] = "enabled"
    core = next(r for r in x.cr.values() if "DNS query" in r["name"])
    core["mitre_defs"] = {"TA0011 - Command and Control": ["T1071.004 - DNS"]}  # pack 1.2.1 label, same technique
    q1 = r1["xql_query"]
    rep = dm.sync(FakeTB([dict(r, mitre=M3) for r in old]), x, P, False)
    r1 = next(r for r in x.cr.values() if U1[:8] in r["name"])
    assert r1["is_enabled"] is True and r1["xql_query"] == q1 and r1["mitre_defs"] == M3["defs"]  # MITRE only
    assert next(r for r in x.cr.values() if U2[:8] in r["name"])["mitre_defs"] == {"TA0040 - Impact": ["T1485 - Data Destruction"]}
    b3 = next(b for b in x.bioc.values() if U3[:8] in b["name"])
    assert b3["mitre_technique_id_and_name"] == M3["techniques"] and b3["status"] == "disabled"  # recreated, still disabled
    b4 = next(b for b in x.bioc.values() if U4[:8] in b["name"])
    assert b4["status"] == "enabled" and not b4.get("mitre_technique_id_and_name")  # enabled BIOC: reported only
    assert [n for _, n in rep["mitre_pending"]] and U4[:8] in rep["mitre_pending"][0][1]
    core = next(r for r in x.cr.values() if "DNS query" in r["name"])
    assert core["mitre_defs"] == {"TA0011 - Command and Control": ["T1071.004 - Application Layer Protocol: DNS"]}
    assert not rep["updated"] and not rep["update_available"] and not rep["errors"]
    # second run: nothing left to do
    rep = dm.sync(FakeTB([dict(r, mitre=M3) for r in old]), x, P, False)
    assert not rep["mitre_updated"] and rep["mitre_pending"]


def test_backfill_mitre_on_fallback_correlation():
    x = FakeX()
    q3 = 'dataset = xdr_data\n| filter a = "y"'
    r3 = rule(U3, "bioc", q3)
    x.bioc_reject.add(dm.tb_name(r3["title"], U3))
    dm.sync(FakeTB([r3]), x, P, False)  # refused as a BIOC: disabled correlation rule instead, no MITRE (pack 1.2.1)
    fb = next(r for r in x.cr.values() if U3[:8] in r["name"])
    fb["mitre_defs"] = None
    rep = dm.sync(FakeTB([dict(r3, mitre=M3)]), x, P, False)
    fb = next(r for r in x.cr.values() if U3[:8] in r["name"])
    assert fb["mitre_defs"] == M3["defs"] and rep["mitre_updated"] and not x.bioc


def test_library_writes_only_changed_queries():
    x = FakeX()
    dm.sync(FakeTB([rule(U1)]), x, P, False)
    first = x.writes
    assert first >= 1 and x.lib
    dm.sync(FakeTB([rule(U1)]), x, P, False)
    assert x.writes == first  # nothing changed: nothing re-sent


def test_backfill_mitre_when_dataset_is_gone():
    x = FakeX()
    dm.sync(FakeTB([rule(U1)]), x, P, False)  # created while the tenant held the dataset
    cr = next(r for r in x.cr.values() if U1[:8] in r["name"])
    cr["mitre_defs"] = {}
    x.gone = {"x"}  # dataset since removed: an update is still accepted
    dm.sync(FakeTB([dict(rule(U1), mitre=M3)]), x, P, False)
    assert cr["mitre_defs"] == M3["defs"] or next(r for r in x.cr.values() if U1[:8] in r["name"])["mitre_defs"] == M3["defs"]


Y1 = """import "hash"
// header comment
rule TB_20261201_demo : tag1
{
    meta:
        author = "Threat Brief (tlpclear.fr)"
        description = "demo // not a comment"
    strings:
        $a = "http://evil.example/x" ascii   // trailing comment
        $re = /https?:\\/\\/[a-z]{3,}\\.example\\//
        $h = { 4D 5A /* inline */ 90 00 }
    condition:
        uint16(0) == 0x5A4D and any of them
}
"""
Y2 = """rule TB_20261202_first { strings: $a = "one" condition: $a }

rule TB_20261202_second
{
    meta:
        description = "second"
    strings:
        $a = "two"
    condition:
        $a
}
"""
PY = dict(P, sync_yara="true")


def yara_setup(*contents):
    tb = FakeTB([])
    tb.yara = [{"uuid": u, "title": f"Y{i}", "content": c} for i, (u, c) in enumerate(zip((U1, U2, U3), contents))]
    return tb, FakeX()


def test_yara_text_helpers():
    clean = dm.yara_strip(Y1)
    assert "header comment" not in clean and "trailing comment" not in clean and "inline" not in clean
    assert '"demo // not a comment"' in clean and '"http://evil.example/x"' in clean and "\\/\\/[a-z]" in clean
    imports, rules = dm.yara_split(Y1)
    assert imports == 'import "hash"' and [n for n, _ in rules] == ["TB_20261201_demo"]
    assert [n for n, _ in dm.yara_split(Y2)[1]] == ["TB_20261202_first", "TB_20261202_second"]
    marked, sig = dm.yara_mark(rules[0][1], U1)
    assert f'tb = "{U1}:{sig}"' in marked and dm.h12(dm.yara_canon(marked)) == sig
    # the signature survives what the tenant does to the text, and changes with the detection logic
    rewritten = "\n".join("\t" + ln.strip() for ln in marked.splitlines()).replace("(0)", "( 0 )")
    assert dm.h12(dm.yara_canon(rewritten)) == sig
    assert dm.h12(dm.yara_canon(rewritten.replace("0x5A4D", "0x5A4E"))) != sig
    one_line, sig2 = dm.yara_mark(dm.yara_split(Y2)[1][0][1], U2)  # a rule without a meta section gets one
    assert "meta:" in one_line and dm.h12(dm.yara_canon(one_line)) == sig2


def test_yara_is_on_by_default_and_can_be_turned_off():
    for off in ("false", False, "False"):
        tb, x = yara_setup(Y1)
        rep = dm.sync(tb, x, dict(P, sync_yara=off), dry_run=False)
        assert x.yara_rules() == [] and "yara" not in rep
    for on in ({}, {"sync_yara": None}, {"sync_yara": ""}, {"sync_yara": True}, {"sync_yara": "true"}):  # absent on an older instance
        tb, x = yara_setup(Y1)
        rep = dm.sync(tb, x, dict(P, **on), dry_run=False)
        assert [r["name"] for r in x.yara_rules()] == ["TB_20261201_demo"] and "yara" in rep


def test_yara_sync_creates_and_is_idempotent():
    tb, x = yara_setup(Y1, Y2)
    dry = dm.sync(tb, x, PY, dry_run=True)
    assert len([c for c in dry["created"] if c[0] == "yara"]) == 3 and x.yara_rules() == []
    rep = dm.sync(tb, x, PY, dry_run=False)
    assert sorted(r["name"] for r in x.yara_rules()) == ["TB_20261201_demo", "TB_20261202_first", "TB_20261202_second"]
    assert not rep["errors"] and all(dm.yara_owner(r["rule_content"]) for r in x.yara_rules())
    calls = x.yara_calls
    again = dm.sync(tb, x, PY, dry_run=False)
    assert x.yara_calls == calls and not [c for k in ("created", "updated", "deleted", "modified_locally") for c in again[k]]


def test_yara_update_retire_and_local_edits():
    tb, x = yara_setup(Y1, Y2)
    dm.sync(tb, x, PY, dry_run=False)
    x.yara["analyst_rule"] = {"id": "own", "name": "analyst_rule", "rule_content": "rule analyst_rule { condition: true }"}
    # upstream changes the first rule, the analyst edits the second, the third is retired upstream
    tb.yara[0]["content"] = Y1.replace("0x5A4D", "0x5A4E")
    x.yara["TB_20261202_first"]["rule_content"] = x.yara["TB_20261202_first"]["rule_content"].replace('"one"', '"mine"')
    tb.yara[1]["content"] = Y2.split("\n\n")[0].replace('"one"', '"upstream"')
    old_id = x.yara["TB_20261201_demo"]["id"]
    rep = dm.sync(tb, x, PY, dry_run=False)
    assert ("yara", "TB_20261201_demo") in rep["updated"] and x.yara["TB_20261201_demo"]["id"] != old_id
    assert "0x5A4E" in x.yara["TB_20261201_demo"]["rule_content"]
    assert ("yara", "TB_20261202_first") in rep["modified_locally"] and '"mine"' in x.yara["TB_20261202_first"]["rule_content"]
    assert ("yara", "TB_20261202_second") in rep["deleted"] and "TB_20261202_second" not in x.yara
    assert "analyst_rule" in x.yara and not rep["errors"]
    # a retired rule the analyst edited stays
    tb.yara = [tb.yara[0]]
    rep = dm.sync(tb, x, PY, dry_run=False)
    assert "TB_20261202_first" in x.yara and ("yara", "TB_20261202_first (retired upstream)") in rep["modified_locally"]


def test_yara_name_clash_and_invalid_rule_do_not_block_the_rest():
    tb, x = yara_setup(Y1, Y2.replace('"two"', '"INVALID"'))
    x.yara = {"TB_20261201_demo": {"id": "own", "name": "TB_20261201_demo", "rule_content": "rule TB_20261201_demo { condition: true }"}}
    rep = dm.sync(tb, x, PY, dry_run=False)
    assert x.yara["TB_20261201_demo"]["id"] == "own" and "TB_20261202_first" in x.yara and "TB_20261202_second" not in x.yara
    assert any("not a Threat Brief rule" in e for e in rep["errors"]) and any("TB_20261202_second" in e for e in rep["errors"])


def test_yara_failure_never_blocks_the_sync():
    tb, x = yara_setup(Y1)
    tb._rules = [rule(U3)]
    x.yara_rules = lambda: (_ for _ in ()).throw(RuntimeError("HTTP 500"))
    rep = dm.sync(tb, x, PY, dry_run=False)
    assert ("correlation", dm.tb_name("Rule", U3)) in rep["created"] and any("yara: sync skipped" in e for e in rep["errors"])
    # a key whose role does not cover YARA rules: reported once, not as an error
    x.yara_rules = lambda: (_ for _ in ()).throw(RuntimeError("Error in API call [403] - Forbidden"))
    rep = dm.sync(tb, x, PY, dry_run=False)
    assert not rep["errors"] and "not allowed to manage YARA rules" in rep["yara"][0]


def test_pack_version_matches_the_pack_metadata():
    import os
    meta = json.load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "pack_metadata.json")))
    assert dm.PACK_VERSION == meta["currentVersion"]


def test_pack_update_notice(monkeypatch):
    monkeypatch.setattr(dm, "PACK_VERSION", "1.2.3")
    assert dm.pack_notice({}) is None and dm.pack_notice({"pack_version": "1.2.3", "pack_min_version": "1.1.0"}) is None
    assert dm.pack_notice({"pack_version": "1.2.2"}) is None and dm.pack_notice({"pack_version": "soon"}) is None
    level, msg = dm.pack_notice({"pack_version": "1.10.0", "pack_min_version": "1.1.0", "pack_url": "https://example.org/r"})
    assert level == "info" and "1.10.0" in msg and "installed 1.2.3" in msg and "https://example.org/r" in msg
    assert dm.pack_notice({"pack_version": "2.0.0", "pack_min_version": "1.3.0"})[0] == "error"
    # an older service that does not publish the version yet: nothing is reported
    tb, x = FakeTB([rule(U1)]), FakeX()
    assert "pack_update" not in dm.sync(tb, x, P, dry_run=True)
    tb.pack = {"pack_version": "1.3.0", "pack_min_version": "1.1.0"}
    rep = dm.sync(tb, x, P, dry_run=True)
    assert "1.3.0" in rep["pack_update"][0] and not rep["errors"]
    tb.pack = {"pack_version": "2.0.0", "pack_min_version": "1.9.0"}
    rep = dm.sync(tb, x, P, dry_run=True)
    assert "pack_update" not in rep and "no longer supported" in rep["errors"][0]


def test_yara_rules_survive_a_service_that_does_not_publish_them():
    tb, x = yara_setup(Y1)
    dm.sync(tb, x, PY, dry_run=False)
    assert len(x.yara_rules()) == 1
    rep = {k: [] for k in ("created", "updated", "deleted", "modified_locally", "errors")}
    dm.sync_yara({"rules": []}, x, rep, False)  # no "yara" key at all
    assert len(x.yara_rules()) == 1 and not rep["deleted"] and "not published" in rep["yara"][0]
    dm.sync_yara({"yara": []}, x, rep, False)  # published and empty: the rule was withdrawn
    assert x.yara_rules() == [] and rep["deleted"] == [("yara", "TB_20261201_demo")]


def test_yara_marker_placement_and_refused_update_restores_the_previous_version():
    for src in ('rule A { meta: author = "x" strings: $a = "meta: not this one" condition: $a }',
                'rule A\n{\n    strings:\n        $a = "one"\n    condition:\n        $a\n}',
                'rule A : t1 t2 {\n  meta:\n    author = "x"\n  condition:\n    true\n}'):
        marked, sig = dm.yara_mark(dm.yara_split(src)[1][0][1], U1)
        assert marked.count("meta") - src.count("meta") in (0, 1) and len(re.findall(r"\bmeta\s*:", dm.yara_strip(marked).split("strings")[0].split("condition")[0])) == 1
        assert dm.h12(dm.yara_canon(marked)) == sig and marked.index("tb = ") < marked.index("condition")
    import yara
    for src in (Y1, Y2):
        for name, text in dm.yara_split(src)[1]:
            yara.compile(source=dm.yara_split(src)[0] + "\n" + dm.yara_mark(text, U1)[0])
    tb, x = yara_setup(Y1)
    dm.sync(tb, x, PY, dry_run=False)
    before = x.yara["TB_20261201_demo"]["rule_content"]
    tb.yara[0]["content"] = Y1.replace('"http://evil.example/x"', '"INVALID"')
    rep = dm.sync(tb, x, PY, dry_run=False)
    assert x.yara["TB_20261201_demo"]["rule_content"] == before
    assert any("refused" in e or "failed validation" in e for e in rep["errors"]) and any("previous version was restored" in e for e in rep["errors"])


def test_yara_ownership_is_strict_and_edits_inside_literals_are_seen():
    marked, sig = dm.yara_mark(dm.yara_split(Y1)[1][0][1], U1)
    assert dm.yara_owner(marked)[:2] == (U1, sig)
    entry = f'tb = "{U1}:{sig}"'
    body = 'strings:\n $a = "one two"\n $re = /a b+/\n condition:\n any of them\n}'
    # the marker text anywhere else than a tb entry of the meta section does not make a rule ours
    for foreign in (f'rule R {{\n // {entry}\n {body}', f'rule R {{\n /* meta: {entry} */\n {body}',
                    f'rule R {{\n meta:\n  note = "{U1}:{sig}"\n  x{entry}\n {body}',
                    f'rule R {{\n strings:\n  $tb = "{U1}:{sig}"\n condition:\n  $tb\n}}',
                    f'rule R {{\n meta:\n  description = "meta: {entry}"\n {body}',
                    f'rule R {{\n meta:\n  tb = "{U1}:short"\n {body}', "rule R { condition: true }", ""):
        assert dm.yara_owner(foreign) is None, foreign
    # spaces count inside a quoted string or a regular expression, nowhere else
    ours, s1 = dm.yara_mark('rule R {\n meta:\n  author = "x"\n ' + body, U1)
    assert dm.h12(dm.yara_canon(ours.replace("any of them", "any   of\n\tthem").replace("$a =", "$a   ="))) == s1
    assert dm.h12(dm.yara_canon(ours.replace('"one two"', '"onetwo"'))) != s1
    assert dm.h12(dm.yara_canon(ours.replace("/a b+/", "/ab+/"))) != s1
    assert dm.h12(dm.yara_canon(ours.replace('author = "x"', 'author = "x y"'))) != s1
    # an analyst edit that only removes a space in a string keeps the rule theirs, upstream change or not
    tb, x = yara_setup('rule TB_edit {\n meta:\n  author = "x"\n ' + body)
    dm.sync(tb, x, PY, dry_run=False)
    x.yara["TB_edit"]["rule_content"] = x.yara["TB_edit"]["rule_content"].replace('"one two"', '"onetwo"')
    tb.yara = []
    rep = dm.sync(tb, x, PY, dry_run=False)
    assert "TB_edit" in x.yara and not rep["deleted"] and rep["modified_locally"]


def test_yara_split_sees_rules_declared_on_one_line_and_ignores_literals():
    src = 'import "pe"\nrule A { strings: $a = "} rule Fake {" condition: $a } rule B { condition: true }\nprivate rule C { condition: true }'
    imports, rules = dm.yara_split(src)
    assert imports == 'import "pe"' and [n for n, _ in rules] == ["A", "B", "C"]
    assert rules[0][1].endswith("condition: $a }") and rules[2][1].startswith("private rule C")


# ------------------------------------------------------------------ YARA scan, started by an analyst only
class ScanX:
    """Tenant seen by the scan command: synced YARA rules, endpoints, and the scans it was asked to start."""

    def __init__(self, rules, refuse=""):
        self.rules, self.refuse, self.started, self.aborted = rules, refuse, [], []
        self.eps = [
            {"endpoint_id": "e1", "endpoint_name": "WS-01", "os_type": "AGENT_OS_WINDOWS", "endpoint_version": "9.4.0.498", "endpoint_status": "CONNECTED"},
            {"endpoint_id": "e2", "endpoint_name": "WS-02", "os_type": "AGENT_OS_WINDOWS", "endpoint_version": "9.3.0.231", "endpoint_status": "CONNECTED"},
            {"endpoint_id": "e3", "endpoint_name": "SRV-LNX", "os_type": "AGENT_OS_LINUX", "endpoint_version": "9.4.0.10", "endpoint_status": "CONNECTED"},
            {"endpoint_id": "e4", "endpoint_name": "WS-04", "os_type": "AGENT_OS_WINDOWS", "endpoint_version": "9.6.0.12", "endpoint_status": "DISCONNECTED"},
            {"endpoint_id": "e5", "endpoint_name": "WS-05", "os_type": "AGENT_OS_WINDOWS", "endpoint_version": "9.6.0.12", "endpoint_status": "CONNECTED"},
        ] + [{"endpoint_id": f"m{i}", "endpoint_name": f"MANY-{i:03d}", "os_type": "AGENT_OS_WINDOWS", "endpoint_version": "9.4.1",
              "endpoint_status": "CONNECTED"} for i in range(120)]

    def yara_rules(self):
        return [dict(r) for r in self.rules]

    def endpoints(self, field, values):
        key = "endpoint_id" if field == "endpoint_id_list" else "endpoint_name"
        low = {v.lower() for v in values}
        return [dict(e) for e in self.eps if e[key].lower() in low]

    def yara_scan_start(self, name, rule_ids, endpoint_ids, scope_type, paths):
        if self.refuse:
            return {"action_id": None, "error": self.refuse}
        self.started.append({"name": name, "rule_ids": rule_ids, "endpoint_ids": endpoint_ids, "scope_type": scope_type, "paths": paths})
        return {"action_id": 4200 + len(self.started), "error": ""}


def scan_tenant(refuse=""):
    tb, x = yara_setup(Y1, Y2)
    dm.sync(tb, x, PY, dry_run=False)
    rules = [dict(r, id=f"id-{r['name']}") for r in x.yara_rules()]
    rules.append({"id": "id-foreign", "name": "TB_20261203_not_ours", "rule_content": 'rule TB_20261203_not_ours { strings: $a = "x" condition: $a }'})
    return ScanX(rules, refuse)


NOW = dm.datetime(2026, 12, 4, 10, 30, tzinfo=dm.timezone.utc)
SCOPE = {"scope_type": "include", "scope_paths": "C:\\Users,%WINDIR%\\Temp"}


def test_yara_scan_runs_only_threat_brief_rules_on_eligible_endpoints():
    x = scan_tenant()
    out = dm.yara_scan(x, dict(SCOPE, hostnames="ws-01,WS-02,SRV-LNX,WS-04,ghost", endpoint_ids="e5"), NOW)
    # a rule without the Threat Brief marker is never run, even with a TB_ name
    assert out["Rules"] == ["TB_20261202_second", "TB_20261202_first", "TB_20261201_demo"] and out["ActionID"] == 4201
    assert out["Endpoints"] == ["WS-01", "WS-05"] and out["ScanName"] == "Threat Brief 2026-12-04 10:30 UTC"
    assert sorted(s.split(":")[0] for s in out["Skipped"]) == ["SRV-LNX", "WS-02", "WS-04", "ghost"]
    assert any("9.4 or later" in s for s in out["Skipped"]) and any("no such endpoint" in s for s in out["Skipped"])
    sent = x.started[0]
    assert sent["endpoint_ids"] == ["e1", "e5"] and sent["scope_type"] == "include" and sent["paths"] == ["C:\\Users", "%WINDIR%\\Temp"]
    assert sent["rule_ids"] == ["id-TB_20261202_second", "id-TB_20261202_first", "id-TB_20261201_demo"]
    text = dm.yara_scan_md(out)
    assert "3 rules on 2 endpoints" in text and "1 rule on 1 endpoint," in dm.yara_scan_md(dict(out, RuleCount=1, EndpointCount=1))
    x.eps.append(dict(x.eps[1], endpoint_id="e2-bis"))  # two records with the same host name: one line, not two
    twice = dm.yara_scan(x, dict(SCOPE, hostnames="WS-01,WS-02", dry_run="true"), NOW)
    assert twice["Skipped"] == ["WS-02: agent 9.3.0.231, YARA scans need 9.4 or later"]
    assert "action 4201" in text and "xdr_yara_scan_data" in text and "threatbrief-yara-scan-abort action_id=4201" in text


def test_yara_scan_selection_by_name_and_days():
    x = scan_tenant()
    by_name = dm.yara_scan(x, dict(SCOPE, endpoint_ids="e1", rules="demo, tb_20261202_FIRST", dry_run="true"), NOW)
    assert by_name["Rules"] == ["TB_20261201_demo", "TB_20261202_first"] and by_name["DryRun"] and by_name["ActionID"] is None
    assert x.started == [] and "dry run" in dm.yara_scan_md(by_name)
    recent = dm.yara_scan(x, dict(SCOPE, endpoint_ids="e1", days="2", dry_run="true"), NOW)
    assert recent["Rules"] == ["TB_20261202_second", "TB_20261202_first"]
    with pytest.raises(Exception, match="No Threat Brief YARA rule matches: not_ours, nope"):  # an unknown name stops everything
        dm.yara_scan(x, dict(SCOPE, endpoint_ids="e1", rules="demo,not_ours,nope"), NOW)
    with pytest.raises(Exception, match="No Threat Brief YARA rule matches this selection"):
        dm.yara_scan(x, dict(SCOPE, endpoint_ids="e1", days="0"), dm.datetime(2027, 3, 1, tzinfo=dm.timezone.utc))
    assert x.started == []


def test_yara_scan_guards():
    x = scan_tenant()
    cases = [
        ({"endpoint_ids": "e1"}, "full_scan=true"),  # a full disk scan is never started by omission
        ({"endpoint_ids": "e1", "scope_type": "include"}, "go together"),
        ({"endpoint_ids": "e1", "scope_paths": "C:\\Users"}, "go together"),
        ({"endpoint_ids": "e1", "scope_type": "only", "scope_paths": "C:\\Users"}, "include or exclude"),
        ({"endpoint_ids": "e1", "scope_type": "include", "scope_paths": "C:/Users"}, "backslashes"),
        ({"endpoint_ids": "e1", "full_scan": "true", **SCOPE}, "remove"),
        (dict(SCOPE), "endpoint_ids or hostnames"),
        (dict(SCOPE, endpoint_ids="e2,e3,e4"), "No endpoint can run this scan"),
        (dict(SCOPE, endpoint_ids="e1", scope_paths=",".join(f"C:\\d{i}" for i in range(51))), "50 paths"),
        (dict(SCOPE, endpoint_ids=",".join(f"m{i}" for i in range(120))), "confirm=true"),
    ]
    for args, message in cases:
        with pytest.raises(Exception, match=message):
            dm.yara_scan(x, args, NOW)
    assert x.started == []
    big = dm.yara_scan(x, dict(SCOPE, endpoint_ids=",".join(f"m{i}" for i in range(120)), confirm="true", scan_name="n" * 150), NOW)
    assert big["EndpointCount"] == 120 and len(big["ScanName"]) == 100
    full = dm.yara_scan(x, {"endpoint_ids": "e1", "full_scan": "true"}, NOW)
    assert full["ScopeType"] == "full" and x.started[-1]["scope_type"] == "" and "whole file system" in dm.yara_scan_md(full)


def test_yara_scan_refusal_is_reported_in_words():
    x = scan_tenant(refuse="no eligible agents were found for the scan")
    with pytest.raises(Exception, match="The tenant refused the scan: no eligible agents"):
        dm.yara_scan(x, dict(SCOPE, endpoint_ids="e1"), NOW)


def test_yara_scan_calls_the_documented_routes(requests_mock):
    x = dm.XClient("https://api-tenant.example", "7", "secret", True, False)
    start = requests_mock.post("https://api-tenant.example/public_api/v1/endpoints/start_yara_scan/", json={"reply": {"action_id": 18423}})
    assert x.yara_scan_start("n", ["r1"], ["e1"], "", []) == {"action_id": 18423, "error": ""}
    assert start.last_request.json() == {"request_data": {"scan_name": "n", "rule_ids": ["r1"], "endpoint_ids": ["e1"]}}
    x.yara_scan_start("n", ["r1"], ["e1"], "exclude", ["C:\\Windows"])
    assert start.last_request.json()["request_data"] == {"scan_name": "n", "rule_ids": ["r1"], "endpoint_ids": ["e1"],
                                                         "scope_type": "exclude", "scope_content": ["C:\\Windows"]}
    requests_mock.post("https://api-tenant.example/public_api/v1/endpoints/start_yara_scan/", status_code=599,
                       json={"reply": {"err_code": 400, "err_msg": "invalid input", "err_extra": "no eligible agents were found"}})
    assert x.yara_scan_start("n", ["r1"], ["e1"], "", [])["error"] == "no eligible agents were found"
    requests_mock.post("https://api-tenant.example/public_api/v1/endpoints/start_yara_scan/", status_code=403, json={"reply": {}})
    assert "Response > Action Center > View/Edit" in x.yara_scan_start("n", ["r1"], ["e1"], "", [])["error"]
    requests_mock.post("https://api-tenant.example/public_api/v1/endpoints/start_yara_scan/", status_code=402, json={"reply": {}})
    assert "license" in x.yara_scan_start("n", ["r1"], ["e1"], "", [])["error"]
    abort = requests_mock.post("https://api-tenant.example/public_api/v1/endpoints/abort_yara_scan/", json={"reply": {"action_id": 184924}})
    assert x.yara_scan_abort(18423)["action_id"] == 184924 and abort.last_request.json() == {"request_data": {"action_id": 18423}}
    eps = requests_mock.post("https://api-tenant.example/public_api/v1/endpoints/get_endpoint/",
                             json={"reply": {"total_count": 1, "endpoints": [{"endpoint_id": "e1"}]}})
    assert x.endpoints("hostname", [f"h{i}" for i in range(150)]) == [{"endpoint_id": "e1"}] * 2 and eps.call_count == 2
    assert eps.last_request.json()["request_data"]["filters"] == [{"field": "hostname", "operator": "in", "value": [f"h{i}" for i in range(100, 150)]}]


# ------------------------------------------------------------------ components chosen at installation
def test_correlation_rules_can_be_left_out():
    bq = "dataset = xdr_data\n| filter a = \"x\""
    off = dict(P, sync_correlations="false")
    x = FakeX()
    dm.sync(FakeTB([rule(U1), rule(U3)]), x, P, dry_run=False)  # correlation rules already there from an earlier installation
    before = {k: dict(v) for k, v in x.cr.items()}
    rep = dm.sync(FakeTB([rule(U1, q='dataset = x | filter a = "changed"'), rule(U2, "bioc", bq)]), x, off, dry_run=False)
    # the BIOC is created; no correlation rule is created, updated nor retired, U3 (withdrawn upstream) included
    assert len(x.bioc) == 1 and x.cr == before
    assert not [c for k in ("created", "updated", "deleted", "disabled_retired") for c in rep[k] if c[0] == "correlation"]
    # a query refused as a BIOC is not turned into a correlation rule
    y = FakeX()
    y.bioc_reject.add(dm.tb_name("Rule", U2))
    rep = dm.sync(FakeTB([rule(U2, "bioc", bq)]), y, off, dry_run=False)
    assert not y.cr and not rep["fallback_to_correlation"] and not rep["created"]
    assert any("correlation rules are turned off" in e for e in rep["not_applicable"])
    # both rule types off: nothing is written, the library and the YARA rules keep their own switches
    z = FakeX()
    dm.sync(FakeTB([rule(U1), rule(U2, "bioc", bq)]), z, dict(off, sync_bioc="false"), dry_run=False)
    assert not z.cr and not z.bioc and len(z.lib) > 0
    # a setting the instance does not have yet (pack updated, instance untouched) means on
    w = FakeX()
    dm.sync(FakeTB([rule(U1)]), w, P, dry_run=False)
    assert len(w.cr) == len(dm.CORE_RULES) + 1
