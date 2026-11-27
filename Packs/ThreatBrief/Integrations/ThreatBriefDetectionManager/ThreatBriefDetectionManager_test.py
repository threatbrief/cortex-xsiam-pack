import json

import ThreatBriefDetectionManager as dm


class FakeTB:
    def __init__(self, rules):
        self._rules = rules

    def rules(self, days):
        return {"rules": self._rules, "dashboards_version": "1.1.0"}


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
        return name != "absent_raw"

    def library(self):
        return [{"xql_query_name": n} for n in self.lib]

    def library_upsert(self, qs):
        self.lib.update({q["xql_query_name"]: q["xql_query"] for q in qs})
        return {"reply": {"errors": []}}

    def library_delete(self, names):
        for n in names:
            self.lib.pop(n)

    def _id(self):
        self.next_id += 1
        return self.next_id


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
