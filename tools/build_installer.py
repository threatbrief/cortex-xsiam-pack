#!/usr/bin/env python3
"""Builds dist/threatbrief_installer.py: the installer source with the pack zip, the dashboards file and the page inlined.

Usage: python3 tools/build_installer.py <pack zip from demisto-sdk prepare-content>
"""
from __future__ import annotations

import base64
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main(pack_zip: str) -> None:
    meta = json.loads((ROOT / "Packs" / "ThreatBrief" / "pack_metadata.json").read_text("utf-8"))
    sys.path.insert(0, str(ROOT / "tools"))
    from build_dashboards import VERSION as DV
    src = (ROOT / "installer" / "threatbrief_installer.src.py").read_text("utf-8")
    page = (ROOT / "installer" / "page.html").read_text("utf-8")
    assert '"""' not in page
    dash = (ROOT / "dist" / f"ThreatBrief_Dashboards_{DV}.json").read_bytes()
    out = (src.replace("__PACK_ZIP_B64__", base64.b64encode(Path(pack_zip).read_bytes()).decode())
              .replace("__DASHBOARDS_B64__", base64.b64encode(dash).decode())
              .replace('r"""__PAGE__"""', 'r"""' + page + '"""')
              .replace('VERSION = "__VERSION__"', f'VERSION = "{meta["currentVersion"]}"')
              .replace('DASHBOARDS_VERSION = "__DASHBOARDS_VERSION__"', f'DASHBOARDS_VERSION = "{DV}"'))
    dst = ROOT / "dist" / "threatbrief_installer.py"
    dst.write_text(out, "utf-8")
    digest = hashlib.sha256(out.encode()).hexdigest()
    (ROOT / "dist" / "threatbrief_installer.py.sha256").write_text(f"{digest}  threatbrief_installer.py\n", "utf-8")
    print(dst, len(out), digest)


if __name__ == "__main__":
    main(sys.argv[1])
