#!/bin/sh
# Builds the pack zip and the installer. Needs demisto-sdk (venv) and a content repo checkout for prepare-content.
set -e
ROOT=$(cd "$(dirname "$0")/.." && pwd)
SDK=${SDK:-demisto-sdk}
CONTENT=${CONTENT:?set CONTENT to a checkout of github.com/demisto/content}
cd "$ROOT"
python3 tools/build_dashboards.py
python3 tools/build_correlations.py
python3 tools/build_playbooks.py
VER=$(python3 -c "import json;print(json.load(open('Packs/ThreatBrief/pack_metadata.json'))['currentVersion'])")
rm -rf "$CONTENT/Packs/ThreatBrief" && cp -r Packs/ThreatBrief "$CONTENT/Packs/" && find "$CONTENT/Packs/ThreatBrief" -name __pycache__ -prune -exec rm -rf {} +
(cd "$CONTENT" && "$SDK" prepare-content -i Packs/ThreatBrief -mp marketplacev2 -o "/tmp/ThreatBrief-$VER" >/dev/null)
cp "/tmp/ThreatBrief-$VER.zip" "dist/ThreatBrief-$VER.zip"
python3 tools/build_installer.py "dist/ThreatBrief-$VER.zip"
