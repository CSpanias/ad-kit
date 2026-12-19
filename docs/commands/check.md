# Check Commands

Execute assessment checks and generate HTML and JSON findings with supporting 
evidence.

```bash
# Run all assessment checks in the established workflow order
ad-kit check
ad-kit check all

# Execute one or more selected assessment modules
ad-kit check ldap smb pass-pol

# Skip checks using a space-separated list at the end
ad-kit check all --exclude ldap smb
ad-kit check ldap smb --exclude ldap

# Limit concurrent target checks; 1 runs them sequentially
ad-kit check --workers 2 ldap smb
ad-kit check smb --workers 8
```

Selected modules are separated by spaces and executed in the order provided,
with one combined report. The former `check run` syntax and comma-separated
check selection are no longer supported; use `ad-kit check ldap smb` instead.
Before checks start, ad-kit shows a Credentials panel listing which checks need
no credentials, the Standard User password, or Domain Administrator
credentials (with the reason, for example password-policy Fine-Grained Password Policy (FGPP) assessment or
Machine Account Quota (MAQ)/Domain Name System (DNS) cleanup). It then asks once for each and reuses them for the whole run,
so checks do not prompt for credentials again. AutoLogon may separately ask
permission to change the RemoteRegistry service for each account and host.
Declining the Standard User password skips the
checks that need it; declining Domain Administrator credentials skips only the
optional Domain Administrator (DA) steps (MAQ and DNS cleanup then needs manual follow-up).
`ldap` needs no credentials; the unauthenticated parts of `smb` (signing,
SMB version 1 (SMBv1)) and `asreproast` (roasting) also run without them.

`--exclude` accepts the exact check names listed below, separated by spaces.
Specify it once, after selected checks and all other options. Without selected
checks, it applies to the full assessment. Comma-separated exclusions are no
longer supported.
Unknown names and excluding every selected check are errors.
`script-path` is an alias for the existing `scriptPath` check and can also be
used in selected checks and `--exclude` lists. Report filenames retain `scriptPath`.

Commands return a nonzero exit status for invalid input or a check that could
not run. Remaining checks still execute and reports are written with coverage
gaps. An incomplete observation alone does not necessarily mean a check failed
to run; review the incomplete checks in the HTML report.
AutoLogon is an exception: unsuccessful routes are console-only diagnostics,
with no coverage gap or clean-result claim. Supplied DA credentials can run its
fallback even without Standard User credentials.

Before checks start, an advisory preflight warns about known missing local tools,
session data and required inventory files. It does not test connectivity, tool
versions or credentials, and does not stop the remaining checks.
The impact notice lists only the selected checks that may probe targets, request
roastable Kerberos material or create temporary objects, and asks for
confirmation (default yes). MAQ and DNS attempt cleanup, but manual
removal may be needed if cleanup fails. Declining cancels the run.

If Pre2k, NoPAC, Authentication Service Response (AS-REP) roasting or Kerberoasting reports Kerberos clock skew,
AD-KIT offers to set the local system clock from that Domain Controller (DC)'s unauthenticated Network Time Protocol (NTP)
response and retry the command once. This affects other processes, needs
permission to set the clock and requires UDP port 123 to the DC. Declining,
an unavailable time source or continued skew leaves the check incomplete.

Checks no longer print their verbose output to the terminal. A live progress
bar shows the current check and an `n/total` counter, and each completed check
prints one result line: `●` (red) with the finding count and IDs, `✔` (green)
for clean, or `!` (yellow) for skipped or incomplete with the reason. A summary
line follows. Full details are in the HTML report. Counts represent checks
processed, including incomplete ones.

Lightweight Directory Access Protocol (LDAP) configuration, Server Message Block (SMB) configuration, and SMB share access use up to four
workers by default. `--workers` accepts one through 16; select a lower value
for sensitive environments. Dependent operations on each target remain
ordered, and check modules themselves still run sequentially. The two
coercion NetExec modules also run concurrently within the limit.

MAQ and DNS display current-run command evidence in the HTML report. LDAP and
SMB each display one anonymous enumeration sample with up to ten result rows;
the checks still cover every target. Known passwords are redacted; review
other potentially sensitive output before sharing screenshots.

Report filenames identify the checks in the current run:

- `ad-kit/ad-kit_findings_all.html` and `.json` for a full run, including
  runs with exclusions.
- `ad-kit/ad-kit_findings_privileged.html` and `.json` for a single check.
- `ad-kit/ad-kit_findings_ldap_smb.html` and `.json` for selected checks,
  using their names in execution order. Repeated names appear once in the
  filename.

Each run replaces the matching report files; reports with other suffixes are
not removed.

After the summary, ad-kit offers to generate an `scp -r` command to retrieve
the entire `ad-kit/` directory, defaulting to yes. Select an interface address
reachable from the local machine and run the displayed command there. Linux's
`ip` command and SSH access to the assessment machine are required.

The command includes all files in `ad-kit/`, including artefacts from previous
runs and potentially sensitive data such as NTDS hashes; recursive SCP follows
symbolic links. It may overwrite files in an existing local `ad-kit/` directory.
The existing ZIP/NTDS retrieval option in `ad-kit enum` is unchanged.

## Screenshot evidence

The HTML report includes a collapsed **Screenshot evidence** view for each
finding, whether or not image export is enabled. To save captured evidence cards
as PNG images as well, add `--screenshot-images`:

```bash
ad-kit check all --screenshot-images
ad-kit check ldap smb --screenshot-images
```

Before preflight or assessment checks start, ad-kit checks for Playwright and
its Chromium browser. If either is missing, it offers to install the missing
dependencies (default yes), using `uv` for Playwright in ad-kit's current
Python environment and Playwright's installer for Chromium. Declining, an
installation failure, or an unusable Chromium stops the assessment. To run
without images, omit `--screenshot-images`.

The check is repeated on each image-enabled run. Updating a `uv`-installed
ad-kit can replace its tool environment and remove the separately installed
Playwright package, so the installation prompt may appear again.

After checks finish, captured cards are exported to `ad-kit/images/`. A finding
with one card uses `<FINDING-ID>.png`; multiple cards use
`<FINDING-ID>-1.png`, `<FINDING-ID>-2.png`, and so on. Findings without
captured screenshot-ready output have a placeholder in the HTML report but
do not produce a PNG. Matching image filenames are overwritten, but older
images not generated in the current run are not removed.

If image rendering fails after the checks, ad-kit warns and may leave partial
images; the HTML report is still written. Screenshot evidence and other
artefacts can contain sensitive assessment data. Review images before sharing
and protect them like the rest of the report.

## Reports and coverage

When a command or host check cannot be completed, ad-kit preserves confirmed
findings and lists incomplete checks in the console and HTML report. The JSON
export contains findings only; consult the collapsed **Incomplete checks**
section at the end of the HTML report for coverage gaps.

In batch runs, a check can show both findings and coverage gaps. MAQ and
scriptPath also summarise their confirmed results separately from any gaps.
The final coverage-gap count is a count of individual incomplete or skipped
operations, not a count of whole checks.

The HTML report is self-contained and has **Copy Markdown** buttons for each 
finding and for its individual commentary, evidence, and remediation sections. 
Affected assets are included in commentary, and references in remediation. 
MAQ and DNS finding evidence is also included in the commentary copy.
Single-column asset and evidence tables are displayed and copied as bullet
lists; multi-column evidence remains tabular.

Individual section copies omit their section titles; the full finding copy
includes them.

## Available Checks

| Check | Command | Description |
|-------|---------|-------------|
| LDAP | `ad-kit check ldap` | LDAP signing, channel binding, anonymous bind |
| SMB | `ad-kit check smb` | SMB signing, SMBv1, anonymous shares, DC users, readable and writable shares |
| AS-REP Roasting | `ad-kit check asreproast` | AS-REP roastable accounts + privileged membership |
| Kerberoasting | `ad-kit check kerberoast` | Kerberoastable accounts + privileged membership |
| AD CS | `ad-kit check adcs` | Certificate template/Certification Authority (CA) misconfigurations (ESC) |
| NoPAC | `ad-kit check nopac` | NoPAC vulnerability on Domain Controllers |
| DNS | `ad-kit check dns` | Active Directory-integrated DNS (ADIDNS) record creation permissions |
| Pre-Windows 2000 | `ad-kit check pre2k` | Pre-2000 computer account passwords |
| Script Path | `ad-kit check script-path` | User logon script path write access (`scriptPath` remains supported) |
| Privileged Groups | `ad-kit check privileged` | Privileged group membership + DCSync rights |
| Delegation | `ad-kit check delegation` | Unconstrained/constrained delegation |
| Password Policy | `ad-kit check pass-pol` | Domain password policy assessment |
| Password Not Required | `ad-kit check password-not-required` | PASSWD_NOTREQD accounts |
| Machine Account Quota | `ad-kit check maq` | Machine account creation quota |
| Tombstone | `ad-kit check tombstone` | Deleted Active Directory (AD) object access |
| Local Administrator | `ad-kit check local-admin` | Local admin access on domain hosts |
| AutoLogon | `ad-kit check autologon` | Winlogon password storage and confirmed Standard User RemoteRegistry control |
| LDAP Info Exposure | `ad-kit check ldap-info` | Sensitive LDAP attribute exposure |
| Authentication Coercion | `ad-kit check coercion` | Coercion attack paths |