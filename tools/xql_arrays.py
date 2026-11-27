"""Parsing at query time of the Threat Brief multi-value fields.

Custom (unsigned) content packs cannot ship parsing rules, so the arrays sent by the collector stay JSON strings in the
datasets. Every query that uses one of these fields converts it right after `dataset = threatbrief_<stream>_raw`.
Keep ARRAYS in sync with the schema of the Threat Brief API (/api/v1/xsiam/schema).
"""
from __future__ import annotations

import re

COMMON = ["categories", "sectors", "countries", "regions", "platforms", "actors", "actor_aliases", "actor_types",
          "actor_countries", "motivations", "malware", "campaigns", "attack_techniques", "attack_tactics", "vendors",
          "products", "cves", "frameworks", "audiences", "source_kinds"]
ARRAYS = {
    "news": {"scalar": COMMON + ["topic_ids", "exec_facts", "exec_why", "market_companies"], "object": ["sources"]},
    "vulns": {"scalar": COMMON + ["cve_aliases", "cwe_ids", "exploit_public_urls", "cpe", "tb_item_ids", "patch_refs"],
              "object": ["sources", "affected_versions", "advisories"]},
    "iocs": {"scalar": COMMON + ["editions", "in_public_blocklists", "vt_tags", "vt_file_names", "vt_categories", "vt_last_dns_records"],
             "object": ["sources", "abusech_hits", "vt_sandbox_verdicts", "vt_yara_hits", "vt_sigma_hits", "vt_ids_hits"]},
    "artifacts": {"scalar": COMMON + ["versions_affected", "payload_behaviors", "behaviors", "exfil_destinations",
                                      "install_hooks", "file_hashes", "aes_match_keys", "targets"], "object": ["sources"]},
    "detections": {"scalar": COMMON + ["false_positives", "references", "related_cves", "related_iocs"],
                   "object": ["sources", "rule_evidence"]},
}
DS_RE = re.compile(r"dataset\s*=\s*threatbrief_(news|vulns|iocs|artifacts|detections)_raw\b")


def inline(query: str) -> str:
    """Inserts `| alter f = json_extract_scalar_array(f, "$")` for every array field the query uses."""
    out, pos = [], 0
    for m in DS_RE.finditer(query):
        stream = m.group(1)
        rest = query[m.end():]
        used_s = [f for f in ARRAYS[stream]["scalar"] if re.search(rf"\b{f}\b", rest)]
        used_o = [f for f in ARRAYS[stream]["object"] if re.search(rf"\b{f}\b", rest)]
        conv = [f'{f} = json_extract_scalar_array({f}, "$")' for f in used_s] + \
               [f'{f} = json_extract_array({f}, "$")' for f in used_o]
        out.append(query[pos:m.end()])
        if conv:
            out.append(" | alter " + ", ".join(conv))
        pos = m.end()
    out.append(query[pos:])
    return "".join(out)
