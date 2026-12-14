# Privileged Groups Check

Reviews privileged group membership, built-in account status, and DCSync
replication rights.

```bash
ad-kit check privileged
```

!!! info "Prerequisite"
    Requires a valid Standard User account (authenticated) and Impacket.

## Probes and evidence

AD-KIT uses Impacket's
[`LDAPConnection`](https://github.com/fortra/impacket/blob/master/impacket/ldap/ldap.py)
for authenticated searches to read enabled users,
privileged groups, the domain security identifier (SID), built-in account status, and DCSync trustee
status. It batches SID lookups and records Lightweight Directory Access Protocol (LDAP) evidence without credentials.
It also runs Impacket's
[`dacledit.py`](https://github.com/fortra/impacket/blob/master/examples/dacledit.py)
discretionary access control list (DACL) reader:

```bash
dacledit.py -action read -rights DCSync -ace-type allowed -target-sid <domain_sid> -dc-ip <dc_ip> <domain>/<username>:<password>
```

The LDAP query selects enabled normal user accounts and reads their
`sAMAccountName` values to calculate group membership counts and percentages.

Privileged group searches cover direct, nested, and primary-group membership.
Nested membership is resolved server-side using the LDAP
`LDAP_MATCHING_RULE_IN_CHAIN` matching rule, so membership through any number
of intermediate groups is included.

## What it checks

The console shows enabled-user counts, percentages, other member-object counts,
and assessments for each group.

ad-kit:

- Flags Domain Admins and Administrators for review if either group contains
  ten or more enabled users, or at least 10% of the enabled user population.
  Other monitored groups retain the 10% review trigger, except Enterprise
  Admins and Schema Admins. Percentages are rounded to one decimal place before
  applying this existing trigger.
- Flags Enterprise Admins and Schema Admins when they contain any member not
  confirmed as the built-in Administrator account (identified by SID/RID 500).
  A missing SID is therefore flagged for review, not assumed to be the built-in
  account. Review whether those memberships are approved and temporary; the
  check cannot determine their operational purpose or duration.
- Counts enabled normal user accounts, including user-type service accounts,
  separately from nested group and computer objects. The "Other" count
  includes disabled or unmatched user accounts and other directory objects.
  Membership includes direct, nested and primary-group results; the counts are
  not additive across groups. Testing-account exclusions apply.
- Treats these thresholds as AD-Kit review heuristics, not official limits or
  proof of excessive access. A result below a trigger does not establish that
  every membership is necessary or authorised.
- Resolves the built-in Guest and Administrator accounts by domain SID and relative identifier (RID)
  before checking their state, including when they have been renamed. Failed
  lookups are reported as incomplete rather than treated as disabled.
  The findings report the observed account names, and Administrator guidance
  depends on whether its name matches the English default. This comparison does not establish whether
  an account was renamed from a localised default name.
  When both accounts are enabled, the HTML report and screenshot combine them
  with Administrator first;
  JSON and SureFormat retain their separate finding IDs.
- Reads the domain DACL with
  [`dacledit.py`](https://github.com/fortra/impacket/blob/master/examples/dacledit.py)
  to find non-default principals with DCSync-related replication rights or
  `GenericAll` on the domain object. Each trustee is looked up by SID, and
  confirmed disabled user and computer accounts are excluded. Group trustees
  remain included because groups do not have an enabled/disabled account
  status. DCSync abuses replication rights to request directory secrets.
  Failed or unreadable status lookups are recorded as incomplete;
  those trustees remain visible with an unknown status.
  Finding commentary includes the redacted command and a bounded selection of
  matching ACEs alongside the complete reported trustee list.
  Long DACL evidence lines wrap within the report card so that their contents
  remain visible.

Previously saved expected trustee SIDs remain excluded for resolved trustees
other than `Cisco_Connector`.
Rerunning `ad-kit enum` creates a new session and resets those saved selections.
Unresolved trustees with both core rights are shown in the console table and
retained in the finding with their SIDs, even if they were previously selected.
Previously approved trustees with unknown LDAP account status also remain flagged.
An unresolved SID does not necessarily indicate a deleted account.

Enabled group managed service accounts (gMSAs) are identified as Microsoft Entra
Cloud Sync candidates only when LDAP returns the gMSA object class and an
`AADConnectProvisioningAgentCredentialStore/<account>` SPN matching their
`sAMAccountName` without its trailing `$`. Names and descriptions alone do not
qualify an account for exclusion. For each new candidate with the core replication
rights, the operator is asked to confirm that it belongs to the deployed Cloud
Sync service and that those rights are approved. The default answer is no.
Approved SIDs are saved in the assessment session's `expected_dcsync_sids` list
and recorded as observations. Declined candidates remain findings; unresolved
identities and domain-wide `GenericAll` remain flagged and are not offered for
approval. Full LDAP and DACL evidence is retained.

Trustees named `MSOL_*` are automatically excluded. Microsoft Entra Connect
express setup creates an `MSOL_`-prefixed Active Directory Domain Services (AD DS) Connector account, and password
hash synchronisation requires both core replication rights. A name prefix
alone does not verify an account's purpose; review the raw DACL evidence when
that assumption is uncertain.

Trustees with `GenericAll` over the domain object are also included, with
`GenericAll` identified separately from explicit replication rights. This
includes `GenericAll` represented by the mapped `FullControl` access mask.
Previously saved expected DCSync SIDs and the `MSOL_*` name exclusion do not
hide `GenericAll`, because it grants broader control than replication rights.
Inherit-only entries and object-specific rights restricted to a different
object type are not treated as domain-wide `GenericAll`.

Otherwise, only trustees with both core rights are included in the table or finding.
Partial rights remain in the raw DACL evidence. Cisco's AD Connector requires
Replicating Directory Changes but not Replicating Directory Changes All; an
account such as `Cisco_Connector` is reported if it has both core rights.
Account-status lookups and their coverage gaps apply only to trustees with both
core rights or `GenericAll`, since partial-right trustees are not included in
this finding.

This is not an effective-permissions calculation: permissions can also be
inherited or combined through group membership, and deny entries can restrict
access. Hiding partial trustees can therefore miss effective access, and a
reported allow entry does not guarantee effective access.

## Basis for access review

[NIST SP 800-53](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final)
supports the underlying access-management principles: AC-2 (Account Management)
covers account reviews, while AC-6 (Least Privilege) limits access to what is
necessary for assigned tasks. The NCSC's
[Identity and access management](https://www.ncsc.gov.uk/collection/10-steps/identity-and-access-management)
guidance similarly supports authorised access and appropriate privileges.

Neither source prescribes the ten-user or 10% screening triggers used
here. These are assessment heuristics for prioritising review, not compliance
limits or proof that access is excessive. Validate flagged accounts against
approved responsibilities, documented business needs, and the organisation's
access policies. Where a policy defines a limit, assess that requirement
separately rather than attributing an assessment trigger to a standard.

## How it works

- **Group membership** counts highlight concentrations of privileged access
  for review against approved roles and business needs.
- **Built-in Guest and Administrator** are well-known, high-value identities
  that should be controlled carefully.
- **DCSync rights** (Replicating Directory Changes and Replicating Directory
  Changes All) let the holder replicate directory data including credential
  material.

## Why it matters

These indicators together surface accounts and rights that could give an
attacker administrative control, directory data, or credential material.

## Findings

| Finding ID | Title |
|------------|-------|
| PRIV-001 | Privileged Active Directory Group Membership Requires Review |
| PRIV-003 | Built-in Guest Account Enabled |
| PRIV-004 | Built-in Administrator Account Enabled |
| PRIV-005 | DCSync-Related Permissions Require Review |

The findings explain context, the authenticated operator's method, and the
significance of the observations. Built-in account findings present the
default-account context first, followed by one method-and-results paragraph
and the account-specific risks, without a redundant account table.
Tool names link to their implementation, and
limitations follow the evidence as closing notes rather than a separate
Technical details section.

Screenshot evidence uses soft-grey captured-output cards with focused proof
highlights rather than tables. PRIV-001 shows the derived review output for
up to five flagged groups, with an explicit count of any omitted groups.

Built-in account cards retain the SID-derived identity, account name,
`userAccountControl` value, and enabled-state interpretation. When both
accounts are enabled, the HTML report uses one shared context, method,
closing note, and remediation introduction, with both account cards.
JSON and SureFormat retain their separate finding IDs and canonical account
table metadata, without repeating that table in the rendered descriptions.

PRIV-005 screenshots include
only applicable replication or domain-wide full-control ACEs for the affected
trustees. The finding lists each principal and SID, identifies domain-wide
`GenericAll` separately, and notes
unverified account statuses in the closing note. Wide screenshot cards
preserve command and ACE lines without wrapping, with a bounded sample and
explicit omission counts.
No directory replication or credential extraction is performed. Other ACEs remain
available in the saved raw evidence.

## Tooling

- [Impacket](https://github.com/fortra/impacket): `dacledit.py`.

## References

- [Microsoft: avoiding excessive privileges](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/best-practices-for-securing-active-directory#avoid-granting-excessive-privileges)
- [NIST - Security and Privacy Controls for Information Systems and Organizations](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final)
- [NCSC - Identity and access management](https://www.ncsc.gov.uk/collection/10-steps/identity-and-access-management)
- [Microsoft: default user accounts](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-default-user-accounts)
- [Altered Security: a primer on DCSync](https://www.alteredsecurity.com/post/a-primer-on-dcsync-attack-and-detection)