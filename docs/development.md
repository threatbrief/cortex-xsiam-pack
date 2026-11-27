# Building from source

[Back to README](../README.md)

## Layout

| Path | Content |
| --- | --- |
| `Packs/ThreatBrief/` | The content pack, in the layout of [demisto/content](https://github.com/demisto/content): integrations, playbooks, release notes, metadata |
| `Packs/ThreatBrief/Integrations/*/` | One folder per integration: code (`.py`), definition (`.yml`), description, image and unit tests (`_test.py`) |
| `installer/threatbrief_installer.src.py` | Source of the installer (standard library only) |
| `installer/page.html` | The page of the installer assistant, in English and French |
| `tools/build_dashboards.py` | Generates the four dashboards, their queries and drill-downs |
| `tools/build_correlations.py` | Generates the five core rules of the pack |
| `tools/build_playbooks.py` | Generates the three job playbooks |
| `tools/build_installer.py` | Inlines the pack zip, the dashboards file and the page into the installer |
| `tools/build_all.sh` | Runs all of the above, then `demisto-sdk prepare-content` |
| `tools/check_xql.py` | Checks the syntax of the generated queries against a tenant, without creating anything |
| `tools/xql_arrays.py` | Query-time conversion of the multi-value fields |
| `tools/*.json` | Generated query lists, used by the checks |

Built files are not committed here: they are attached to each [release](../../../releases).

## Requirements

- Python 3.10 or later.
- [demisto-sdk](https://github.com/demisto/demisto-sdk) in a virtual environment: `python3 -m venv ~/.venvs/demisto-sdk && ~/.venvs/demisto-sdk/bin/pip install demisto-sdk`.
- A checkout of [demisto/content](https://github.com/demisto/content) for `prepare-content` (a shallow clone is enough).
- PyYAML for the generators: `pip install pyyaml`.

## Unit tests

The integrations import `demistomock` and `CommonServerPython`. Take both from demisto/content:

```
mkdir -p ~/.content-stubs
cp <content>/Tests/demistomock/demistomock.py ~/.content-stubs/
cp <content>/Packs/Base/Scripts/CommonServerPython/CommonServerPython.py ~/.content-stubs/
cd Packs/ThreatBrief/Integrations/ThreatBriefDetectionManager
PYTHONPATH=~/.content-stubs:. python3 -m pytest -q
```

Run the same in each integration folder. The tests use fakes of the Threat Brief API and of the tenant: they need no network and no key.

## Building a release

```
SDK=~/.venvs/demisto-sdk/bin/demisto-sdk CONTENT=<content checkout> sh tools/build_all.sh
```

Output in `dist/`:

| File | Built by |
| --- | --- |
| `ThreatBrief-<version>.zip` | `demisto-sdk prepare-content -mp marketplacev2` |
| `ThreatBrief_Dashboards_<dashboards version>.json` | `tools/build_dashboards.py` |
| `threatbrief_installer.py` and `.sha256` | `tools/build_installer.py` |

The pack version comes from `Packs/ThreatBrief/pack_metadata.json`; the dashboards version from `VERSION` in `tools/build_dashboards.py`.

## Checking a published installer

The installer is its source, plus the pack zip, the dashboards file and the page, inlined as they are. Given the zip and the dashboards file of a release, it rebuilds byte for byte:

```
git checkout v<version>
mkdir -p dist
cp <release>/ThreatBrief_Dashboards_<dashboards version>.json dist/
python3 tools/build_installer.py <release>/ThreatBrief-<version>.zip
sha256sum dist/threatbrief_installer.py   # same as threatbrief_installer.py in SHA256SUMS
```

The zip itself is not byte-reproducible (`prepare-content` stamps times), but you can unzip it and compare its files with `Packs/ThreatBrief`.

## Checking queries against a tenant

```
export XSIAM_API_URL=https://api-<tenant>.xdr.<region>.paloaltonetworks.com
export XSIAM_API_KEY_ID=<id> XSIAM_API_KEY=<key>
python3 tools/check_xql.py < tools/queries.json
```

It starts each query and reads the result; nothing is created on the tenant. A query on a dataset the tenant does not have yet answers *Datasets not found* only after it parsed: that counts as valid.

## Conventions worth knowing

- **Never let a command output become indicators**: every `CommandResults` of the pack sets `ignore_auto_extract=True`. Its readable output carries links to tlpclear.fr and to source articles.
- **Multi-value fields are JSON text**: custom content packs cannot ship parsing rules, so every query converts the arrays it uses (`tools/xql_arrays.py`).
- **Dashboards**: a column chart shows at most 15 categories, so per-day charts are pivoted to one row per day. Drill-down variables (`$x_axis.value`, `$row.<field>`…) are written **without quotes**: Cortex XSIAM inserts a quoted string; inside quotes they stay literal.
- **BIOCs** refuse `config case_sensitive = false` but accept `lowercase()` and `~= "(?i)…"`. The BIOC update API refuses existing rule ids, hence delete and recreate for a disabled BIOC.
- **Ownership marker** `[tb:<uuid>:<sig>:<qhash>]`: the Detection Manager only touches objects that carry it, and treats a changed query hash as an analyst edit.
