# Password Policy Check

Retrieves the domain password and account-lockout policy and assesses each
setting against the ad-kit baseline.

```bash
ad-kit check pass-pol
```

!!! info "Prerequisite"
    Requires a valid Standard User account. Fine-grained policy assessment is
    optional and prompts for Domain Administrator credentials.

## LDAP queries

AD-KIT reads the default domain policy with Impacket's authenticated
[`LDAPConnection`](https://github.com/fortra/impacket/blob/master/impacket/ldap/ldap.py).
If the
optional fine-grained policy assessment is selected, it also queries password
settings objects and their assignments. Evidence is saved in
`ad-kit/evidence/password-policy-fine-grained.txt`.

The check also queries the testing account's
[`msDS-ResultantPSO`](https://learn.microsoft.com/en-us/windows/win32/adschema/a-msds-resultantpso)
attribute.
When a policy is returned, a second query identifies its full distinguished
name and matches its settings to the enumerated policies. These outputs are
saved as `password-policy-resultant.txt` and `password-policy-resultant-pso.txt`
in the evidence directory.

If the testing account is identified but no resultant policy is returned, the
default domain policy is presumed to apply. An unsuccessful or ambiguous
account query is reported as unknown.

If a resultant policy is returned but
its settings cannot be matched, the check reports the policy and records the
assessment as incomplete. This result applies only to the testing account;
other accounts may have different effective policies. An omitted attribute may
also reflect directory read permissions.

An unsuccessful search or incomplete assignment range is recorded as incomplete
rather than assuming all policies or assignments were returned. Intervals that
cannot be represented exactly in whole minutes are reported as unknown.

## What it checks

ad-kit reads the default domain policy and compares each setting against the
baseline:

| Setting | Baseline |
|---------|----------|
| Minimum password length | at least 12 characters |
| Password history | at least 2 remembered passwords |
| Minimum password age | at least 1 day |
| Password complexity | enabled |
| Lockout threshold | 1 to 10 attempts |
| Lockout duration | at least 30 minutes |
| Observation window | at least 15 minutes |

Settings that cannot be parsed are shown as **Unknown** and are not treated as
either compliant or weak. They are also listed as incomplete in the report.
Check `ad-kit/evidence/password-policy.txt` for the raw output.

An account lockout threshold of zero disables lockout; the duration and
observation window are then not applicable.
AD-KIT reports **Until manually unlocked** for the documented Lightweight Directory Access Protocol (LDAP)
manual-unlock value. An invalid or ambiguous duration is **Unknown** and the
check is incomplete. Maximum password age is not assessed or displayed; its
LDAP value remains in the evidence file.
A password not expiring automatically is not treated as a standalone weakness;
credential management must be assessed in context.

The finding's commentary, recommendations, and references are selected for
the settings below the ad-kit baseline; compliant or unknown settings do not
produce recommendations. Commentary explains each flagged setting and its
potential impact. PASS-001 reports minimum password age in days, matching the
Microsoft setting; intervals shorter than one day are reported as less than
one day. For a short minimum password age, it explains password
cycling in the context of that policy's reported password history. Review the
baseline and each finding in the context of the organisation's requirements
and other password controls.

The commentary identifies the authenticated operator and Impacket LDAP method,
including the additional Domain Administrator identity when fine-grained
policies are requested. Routine filters and raw LDAP attribute lists remain in
saved evidence rather than a separate Technical details section. The commentary
shows summaries of the default policy and up to five fine-grained policies
before discussing their settings; additional policies remain in the discussion.
A closing note explains the read-only scope, contextual controls, policy-coverage
limitations, and any captured query errors. Remediation uses a direct
introduction followed by setting-specific actions and a validation bullet.
The introduction identifies whether the default policy, affected fine-grained
policies, or both require review. Minimum password lengths remain numeric in
commentary, and reported fine-grained policy assignments are highlighted in
screenshot evidence.
References use descriptive page headings.

## How it works

The password and account-lockout policy controls how resistant the domain is to
password guessing:

- **Minimum length, history, and complexity** make passwords harder to guess
  and to recycle.
- **Minimum age** prevents a user cycling passwords immediately to defeat
  password history.
- **Lockout threshold** is the number of failed attempts that lock an account.
  A value of zero disables lockout entirely and permits unlimited guessing.
- **Lockout duration** is how long a locked account remains unavailable.
- **Observation window** is the period after which the failed-attempt count is
  reset.

These settings interact, so ad-kit assesses them together. For example, a very
high lockout threshold gives an attacker many attempts, and a short observation
window means those attempts are forgotten quickly.

Fine-Grained Password Policies (Password Settings Objects) can override the
default policy for specific users and groups, so the effective policy for an
individual account may differ from the default domain policy that this check
reads. When requested, ad-kit assesses the reported policies against the same
baseline and displays each policy's settings, assessments, reported assignments,
and precedence in a separate table. Relevant settings and assignments are also
included in the finding. The fine-grained assessment flags reversible password
encryption.

Screenshot evidence presents the observed default policy and each returned
fine-grained policy as separate readable cards. The cards identify the target,
show settings as captured-output summaries rather than tables, and display
reported assignments and precedence without assuming effective coverage.
Soft-grey cards and amber highlights identify the flagged values, with long
lines left unwrapped.
Unknown settings and incomplete assignments remain labelled. The full LDAP
query output is retained in the evidence directory.

An assignment to a broad group does not prove that the policy applies
to every user: direct assignments, group membership and precedence affect the
resultant policy.

The finding identifies default-policy settings that meet the
baseline in an assigned fine-grained policy, without assuming coverage.
Where no assignments are reported, it does not treat the policy as mitigating
the default-policy findings or include its settings as findings, unless the
policy is confirmed as resultant for the testing account. Weak settings
for reported assignments to other users or groups are included, without
assuming their membership or effective policy.

Verify assignments and the
effective policy for individual accounts.

## Why it matters

Weak password and lockout settings make password spraying, brute force, and
credential stuffing practical, increasing the likelihood of account compromise.

## Findings

| Finding ID | Title |
|------------|-------|
| PASS-001 | Weak Password and Account Lockout Policy |

## Tooling

- [Impacket](https://github.com/fortra/impacket): authenticated LDAP queries.

## References

- [mollysec: Password Spraying Explained](https://mollysec.com/posts/password-spray/)
- [hackndo: password spraying](https://en.hackndo.com/password-spraying/)
- [Microsoft: password policy](https://learn.microsoft.com/en-us/windows/security/threat-protection/security-policy-settings/password-policy)
- [Microsoft: account lockout policy](https://learn.microsoft.com/en-us/windows/security/threat-protection/security-policy-settings/account-lockout-policy)
- [NCSC: updating your password approach](https://www.ncsc.gov.uk/collection/passwords/updating-your-approach)