# Installation

[Français](installation.fr.md) · [Back to README](../README.md)

The installer sets up the whole pack in about ten minutes. It is also the way to repair or update an installation: run it again at any time, every step is idempotent.

## Prerequisites

| You need | Why |
| --- | --- |
| Python 3.9 or later on your computer | The installer uses the standard library only: no `pip install`. |
| The **API URL** of your tenant | Settings, Configurations, API Keys, button *Copy API URL*. It looks like `https://api-<tenant>.xdr.<region>.paloaltonetworks.com`. |
| A **Standard** Cortex XSIAM API key (ID and secret) | Its role must manage content, for example *Instance Administrator*. The installer checks each permission before doing anything. |
| A GitHub account | To create or open your free Threat Brief account on tlpclear.fr. |
| Access to the tenant in your browser | To look at the result. No step of the installation needs it. |

> Least privilege: create a dedicated API key for the installation, with an expiry date. The Detection Manager keeps its own key in its instance (see step 4); give that one a role limited to detection rules, XQL and alert comments if your tenant lets you build one.

## With the installer

1. Download `threatbrief_installer.py` and `SHA256SUMS` from the [latest release](../../../releases/latest), or from [tlpclear.fr/account](https://tlpclear.fr/account).
2. Check the hash:
   - Linux: `sha256sum -c SHA256SUMS --ignore-missing`
   - macOS: `shasum -a 256 threatbrief_installer.py`
   - Windows: `Get-FileHash threatbrief_installer.py -Algorithm SHA256`
3. Run `python3 threatbrief_installer.py` (`py threatbrief_installer.py` on Windows). Your browser opens on `http://127.0.0.1:<random port>/?t=<token>`. If it does not, open the link printed in the terminal.

The assistant then walks through seven steps.

### Step 1: Tenant

Enter the API URL, the key ID and the key. The installer checks that the tenant answers, recognises the product, **Cortex XSIAM or Cortex XDR**, reads the license, and calls each feature once to learn what the tenant can take.

It then lists the Threat Brief components, each one ticked when it can be deployed:

| Component | What is deployed | Kept up to date by |
| --- | --- | --- |
| Correlation rules | Rules created disabled | Daily job *Threat Brief - Detection Sync* |
| BIOC rules | Simple endpoint rules as XQL BIOCs, created disabled. Without them these rules become correlation rules | The same job |
| YARA rules and on-demand scan | YARA rules of the last 90 days, and the scan command | The same job |
| XQL library | Hunting queries tagged `ThreatBrief` | The same job |
| Weekly review | A report on the rules every Monday | Job *Threat Brief - Detection Review* |
| Context on alerts | A comment on Threat Brief alerts | Hourly job *Threat Brief - Alert Enrichment* |
| Datasets | Five `threatbrief_*_raw` datasets | The collector on Cortex XSIAM; the hourly job *Threat Brief - Data Collection* on Cortex XDR |
| Dashboards | Four dashboards. Needs the datasets | Imported again by the installer when a new version exists |
| Indicator feed | Threat Brief indicators in the threat intelligence of the tenant | The feed |
| Reputation commands | `!ip`, `!domain`, `!url`, `!file`, `!cve`. Needs the feed | |

Untick what you do not want, for example to deploy only the correlation rules, the BIOC rules and the YARA rules. Only the instances and the jobs your selection needs are created. A component the tenant refuses is greyed out with the reason: no license, a permission missing on the API key, or a feature the product does not have.

On an update the list shows what is deployed today. A component you untick stops being updated: its Threat Brief job is removed, its switch on the Detection Manager is turned off, its instance is switched off. Rules and data already on the tenant are never deleted.

**On Cortex XDR**: the content pack, the detection rules, the YARA rules, the XQL library, the review, the enrichment and the dashboards deploy as on Cortex XSIAM. The datasets need the data collection add-on. The indicator feed and the reputation commands need Threat Intelligence Management and are left out without it. Cortex XDR has no Jobs page: the installer creates the jobs with the API of the tenant, they run on their schedule, and you manage them by running the installer again.

### Step 2: Threat Brief key

Click **Sign in with GitHub**. The installer opens `tlpclear.fr/account/device` with a code already filled in: approve it, and the installer collects a key created for it, named after your tenant. Nothing to copy. You can also paste an existing `tbk_` key.

### Step 3: Content pack

Uploads the ThreatBrief content pack embedded in the installer and adopts its three playbooks (a job can only run an adopted playbook).

### Step 4: Integrations

Creates or updates four instances, already configured and tested:

| Instance | Settings written by the installer |
| --- | --- |
| Threat Brief Event Collector | URL, Threat Brief key, five streams, 30 days of history |
| Threat Brief Feed | URL, Threat Brief key, actions `block,hunt` |
| Threat Brief Reputation | Source reliability only: no key |
| Threat Brief Detection Manager | Threat Brief URL and key, tenant API URL and the Cortex XSIAM key of step 1, installed dashboards version |

It also adds `tlpclear.fr` to the indicator exclusion list, so that links to the brief never become indicators.

### Step 5: Data

Counts the rows of the five datasets. The first collection takes a few minutes; the step can be retried until news, indicators and detections are present.

### Step 6: Dashboards

Click **Import the dashboards**: the installer imports the four dashboards with the public API of the tenant and records their version. If the tenant refuses, import them by hand:

1. Click **Download the dashboards file**.
2. Open **Dashboards & Reports, Dashboard Manager**, click **Import**, drop the file, click **Import**.
3. Four dashboards appear: Threat Brief - SecOps, Exec, CTI, and Agentic & Supply chain.

### Step 7: Detection rules

Choose the owner of the jobs (a user of the tenant), then the installer creates three jobs and runs the first sync:

| Job | Schedule (UTC) | What it does |
| --- | --- | --- |
| Threat Brief - Detection Sync | daily, 06:30 | Creates or updates the rules, always disabled |
| Threat Brief - Detection Review | Mondays, 07:00 | Quality review: noise, false positives, broken queries, upstream changes, new versions |
| Threat Brief - Alert Enrichment | hourly, at :15 | Adds the Threat Brief context as a comment on new Threat Brief alerts |

The final screen counts the rules created (correlations, BIOCs, library queries) and links to them. **No rule is enabled.** Review the rules named `TB - …` in Detection Rules and enable the ones that fit your environment.

Close the assistant with the button at the end, or `Ctrl+C` in the terminal. The keys typed in the assistant only lived in its memory.

## Manual installation

For a tenant where you do not want to run a script.

1. **Pack**: Marketplace, **Upload**, choose `ThreatBrief-<version>.zip`.
2. **Playbooks**: open each of the three Threat Brief playbooks and click **Adopt** (or *Detach*, depending on the version of the UI).
3. **Instances**: Settings, Configurations, Data Collection, Automation & Feed Integrations. Create the four instances with the settings of the table in step 4. The Threat Brief key comes from [tlpclear.fr/account](https://tlpclear.fr/account).
4. **Exclusion list**: Threat Intel Management, Exclusion list: add `tlpclear.fr` (Domain) and the regex `^https?://([a-z0-9-]+\.)*tlpclear\.fr([/:?#].*)?$` (URL).
5. **Dashboards**: import `ThreatBrief_Dashboards_<version>.json` in the Dashboard Manager.
6. **Jobs**: Incidents & Alerts, Jobs: create the three jobs of step 7, each running the playbook of the same name, with the same schedule.
7. Run the **Threat Brief - Detection Sync** job once.

## Updating

- **Content** (news, indicators, rules) updates by itself: the collector every 15 minutes, the feed every hour, the rules every day.
- **The pack and the dashboards** do not update by themselves, and nothing installs a new version without you. The daily sync and the weekly review report when a new pack or dashboards version exists, with the installed and the available version.
- **To update**, download the latest installer from your Threat Brief account page, check its SHA-256 against the GitHub release, and run it on the same tenant. It detects the installation and switches to update mode:
  - the pack is replaced and its three playbooks are adopted again;
  - **the four instances keep every setting and key**; a parameter added by the new version takes its default value;
  - the jobs keep their schedule and owner;
  - your rules, enabled or edited, are not touched;
  - the Threat Brief sign-in (step 2) is optional: sign in only to replace an expired or revoked key;
  - the dashboards step tells you whether a new file is to be imported.
- An older pack is never installed over a newer one.
- **Repair.** If an instance does not pass its test in update mode (expired or revoked key), go back to step 2, then use *Write the connection settings again*: the Threat Brief key, the URLs and the tenant key of step 1 are written again, your other settings stay.
- Updating from 1.2.2 or earlier works the same way. Those versions do not announce a new pack: only the dashboards notice exists there.

## Removing

1. Disable or delete the three jobs.
2. Delete the rules named `TB - …` (correlations and BIOCs) and the XQL library queries tagged `ThreatBrief`, if you want them gone.
3. Delete the four instances, then uninstall the ThreatBrief pack from the Marketplace.
4. Delete the four dashboards. The datasets expire with your retention settings.
5. Revoke the Threat Brief key on [tlpclear.fr/account](https://tlpclear.fr/account), and the Cortex XSIAM key used by the Detection Manager in your tenant.

## If something fails

See [troubleshooting.md](troubleshooting.md). The installer log is shown in the assistant; keys are masked in it.
