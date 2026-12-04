"""Detection of what a tenant can take, and component selection, on simulated tenant answers."""
import importlib.util
from pathlib import Path

import pytest

spec = importlib.util.spec_from_file_location("inst", Path(__file__).with_name("threatbrief_installer.src.py"))
inst = importlib.util.module_from_spec(spec)
spec.loader.exec_module(inst)


class Tenant:
    def __init__(self, codes=None, lic=None):
        self.codes, self.lic = codes or {}, lic or {}

    def call(self, method, path, body=None, timeout=120):
        if "get_tenant_info" in path:
            return 200, {"reply": self.lic}
        return next((v for k, v in self.codes.items() if k in path), 200), {}


def states(tenant, product):
    return {c: v["state"] for c, v in inst.detect(tenant, product)["features"].items()}


def test_detection_reads_refusals_and_never_takes_an_outage_for_one():
    assert set(states(Tenant(), "xsiam").values()) == {"yes"}
    s = states(Tenant({"yara": 402, "bioc": 403}), "xsiam")  # no license, permission missing: refused
    assert s["yara"] == s["biocs"] == "no" and s["correlations"] == s["review"] == "yes"
    s = states(Tenant({"correlations": 500, "jobs": 0}), "xsiam")  # error or timeout: left to the user, never greyed out
    assert s["correlations"] == s["review"] == s["enrichment"] == "maybe" and "no" not in s.values()
    s = states(Tenant({"correlations": 403, "bioc": 403}), "xsiam")
    assert s["review"] == s["enrichment"] == "no" and s["yara"] == "yes"


def test_detection_on_cortex_xdr_follows_the_license():
    s = states(Tenant(lic={"purchased_pro_per_endpoint": {"agents": 200}}), "xdr")
    assert s["data"] == "maybe" and s["dashboards"] == "yes" and s["feed"] == s["reputation"] == "no"
    s = states(Tenant(lic={"purchased_pro_gb": {"gb": 1}, "purchased_agentix_tim": {"users": 5}}), "xdr")
    assert s["data"] == "yes" and s["feed"] == "maybe"
    s = states(Tenant({"jobs": 403}), "xdr")  # no jobs: nothing that needs a schedule
    assert s["data"] == s["review"] == s["dashboards"] == "no" and s["correlations"] == "yes"


def test_selection_drops_refused_components_and_follows_dependencies():
    feats = states(Tenant({"yara": 402, "bioc": 403}), "xsiam")
    inst.STATE.update(tenant=object(), detect={"features": {k: {"state": v} for k, v in feats.items()}}, product="xsiam")
    s = inst.step_select({"components": ["correlations", "biocs", "yara", "dashboards", "reputation", "review", "unknown"]})
    assert s["components"] == ["correlations", "review"] and set(s["dropped"]) == {"biocs", "yara", "dashboards", "reputation"}
    assert s["jobs"] == [inst.SYNC_JOB, inst.REVIEW_JOB] and s["brands"] == ["Threat Brief Detection Manager"]
    inst.STATE["product"] = "xdr"  # Cortex XDR: the datasets come with their collection job
    s = inst.step_select({"components": ["data", "dashboards"]})
    assert s["jobs"] == [inst.COLLECT_JOB] and s["brands"] == ["Threat Brief Event Collector"]
    inst.STATE["product"] = "xsiam"
    assert inst.COLLECT_JOB not in inst.step_select({"components": ["data", "correlations"]})["jobs"]
    with pytest.raises(RuntimeError, match="at least one"):
        inst.step_select({"components": ["dashboards"]})


def test_license_summary_ignores_expirations_flags_and_breakdowns():
    lic = inst.read_license(Tenant(lic={"purchased_pro_gb": {"gb": 2}, "installed_prevent": 5, "pro_gb_expiration": "Mar 23rd 2027",
                                        "compute_unit_is_trial": True, "installed_pro_cloud_breakdown": [{"usage": 4}],
                                        "purchased_aes": {"agents": 0}, "installed_aes": None}))
    assert lic == {"pro_gb": 2, "prevent": 5}
