"""Evidence-specific introductions for related findings."""

from ad_kit.core.finding import Finding

_TOPICS = {
    "SMB": ("Server Message Block (SMB)", "Server Message Block (SMB) security"),
    "LDAP": (
        "Lightweight Directory Access Protocol (LDAP)",
        "Lightweight Directory Access Protocol (LDAP) security",
    ),
    "PASS": ("Password and account configuration", "password and account configuration"),
    "ASREP": (
        "Authentication Service Response (AS-REP) roasting",
        "Authentication Service Response (AS-REP) roasting",
    ),
    "KERB": ("Kerberoasting", "Kerberos service account"),
    "DELEG": ("Kerberos delegation", "Kerberos delegation"),
    "ADCS": (
        "Active Directory Certificate Services (AD CS)",
        "Active Directory Certificate Services (AD CS)",
    ),
    "PRIV": ("Privileged accounts", "privileged access and account"),
    "LA": ("Administrative access", "administrative access"),
}

# Each entry describes an observed finding and a possible, not established, impact.
_DETAILS = {
    "SMB-001": ("systems not requiring SMB signing", "authentication relay"),
    "SMB-002": (
        "systems supporting SMB version one (SMBv1)",
        "exploitation of vulnerable legacy services",
    ),
    "SMB-003": ("empty-credential SMB enumeration", "unauthorised reconnaissance"),
    "SMB-004": (
        "shares with write-related permissions reported for a standard user",
        "unauthorised file modification or authentication capture and relay where effective "
        "file-write access exists",
    ),
    "LDAP-001": ("LDAP signing not being enforced", "authentication relay or traffic tampering"),
    "LDAP-002": ("LDAP channel binding not being enforced", "authentication relay"),
    "LDAP-003": ("anonymous LDAP binds", "directory enumeration where separately permitted"),
    "PASS-001": ("weak password or account lockout settings", "password guessing"),
    "PASS-002": (
        "accounts configured without a required password",
        "exposure of accounts without appropriate credentials",
    ),
    "ASREP-001": (
        "accounts without Kerberos pre-authentication",
        "offline password cracking",
    ),
    "ASREP-002": (
        "affected accounts in privileged groups",
        "unauthorised access if privileged credentials are recovered",
    ),
    "KERB-001": ("accounts associated with service principal names", "offline password cracking"),
    "KERB-002": (
        "service principal names assigned to privileged accounts",
        "unauthorised access if privileged credentials are recovered",
    ),
    "DELEG-001": ("unconstrained delegation", "impersonation following system compromise"),
    "DELEG-002": (
        "constrained delegation with protocol transition",
        "impersonation following delegated account compromise",
    ),
    "DELEG-003": (
        "delegation configured on privileged accounts",
        "expanded access following privileged account compromise",
    ),
    "DELEG-004": (
        "resource-based constrained delegation relationships",
        "impersonation following compromise of a permitted principal",
    ),
    "ADCS-ESC1": (
        "certificate template settings associated with ESC1",
        "certificate-based impersonation",
    ),
    "ADCS-ESC2": (
        "certificate template settings associated with ESC2",
        "certificate-based impersonation",
    ),
    "ADCS-ESC3": (
        "enrollment agent template settings associated with ESC3",
        "certificate-based impersonation",
    ),
    "ADCS-ESC4": (
        "certificate template control permissions associated with ESC4",
        "unauthorised template modification",
    ),
    "ADCS-ESC6": ("CA settings associated with ESC6", "certificate-based impersonation"),
    "ADCS-ESC7": ("CA permissions associated with ESC7", "unauthorised CA management"),
    "ADCS-ESC8": ("certificate enrolment settings associated with ESC8", "authentication relay"),
    "ADCS-ESC9": ("certificate template settings associated with ESC9", "weak certificate mapping"),
    "ADCS-ESC10": (
        "certificate mapping settings associated with ESC10",
        "certificate-based impersonation",
    ),
    "ADCS-ESC11": ("CA RPC settings associated with ESC11", "authentication relay"),
    "ADCS-ESC13": (
        "issuance policy settings associated with ESC13",
        "unexpected group membership during certificate authentication",
    ),
    "ADCS-ESC15": (
        "legacy certificate template settings associated with ESC15",
        "certificate-based impersonation",
    ),
    "ADCS-ESC16": ("CA settings associated with ESC16", "weak certificate mapping"),
    "ADCS-ESC17": (
        "certificate template settings associated with ESC17",
        "server impersonation",
    ),
    "PRIV-001": ("privileged group membership requiring review", "privileged account compromise"),
    "PRIV-003": ("an enabled built-in Guest account", "unattributed access where permitted"),
    "PRIV-004": ("an enabled built-in Administrator account", "high-impact account compromise"),
    "PRIV-003-004": (
        "enabled built-in Administrator and Guest accounts",
        "high-impact account compromise or unattributed access",
    ),
    "PRIV-005": ("unexpected directory replication rights", "exposure of directory credentials"),
    "LA-001": (
        "standard user `ADMIN$` share access on domain-joined systems",
        "lateral movement following account compromise",
    ),
    "LA-002": (
        "standard user `ADMIN$` share access on domain controllers",
        "domain compromise following account compromise",
    ),
}

_ACTIONS = {
    "SMB-001": "require SMB signing",
    "SMB-002": "disable SMB version one (SMBv1)",
    "SMB-003": "restrict unnecessary anonymous and Guest access",
    "SMB-004": "review and restrict share permissions",
    "LDAP-001": "enforce LDAP signing",
    "LDAP-002": "enforce LDAP channel binding",
    "LDAP-003": "review anonymous LDAP binds and directory access",
    "PASS-001": "strengthen password and account lockout settings",
    "PASS-002": "review accounts configured without a required password",
    "ASREP-001": "enable Kerberos pre-authentication where feasible",
    "ASREP-002": "review affected accounts' privileged group memberships",
    "KERB-001": "strengthen service account credentials",
    "KERB-002": "review the privileges of affected service accounts",
    "DELEG-001": "remove unnecessary unconstrained delegation",
    "DELEG-002": "review and restrict delegation with protocol transition",
    "DELEG-003": "review delegation assigned to privileged accounts",
    "DELEG-004": "review resource-based delegation permissions",
    "ADCS-ESC1": "secure vulnerable certificate templates",
    "ADCS-ESC2": "restrict templates that allow any-purpose certificates",
    "ADCS-ESC3": "restrict enrollment-agent certificate templates",
    "ADCS-ESC4": "restrict certificate template control permissions",
    "ADCS-ESC6": "disable requester-specified SANs on certification authorities",
    "ADCS-ESC7": "restrict certification authority management permissions",
    "ADCS-ESC8": "protect certificate enrolment against authentication relay",
    "ADCS-ESC9": "review templates that omit the certificate security extension",
    "ADCS-ESC10": "review certificate mapping configuration",
    "ADCS-ESC11": "require encryption for CA RPC requests",
    "ADCS-ESC13": "review issuance policies linked to Active Directory groups",
    "ADCS-ESC15": "secure vulnerable certificate templates",
    "ADCS-ESC16": "ensure certification authorities issue the certificate security extension",
    "ADCS-ESC17": "restrict templates that allow requester-specified server identities",
    "PRIV-001": "review privileged group membership",
    "PRIV-003": "restrict unnecessary Guest access",
    "PRIV-004": "protect the built-in Administrator account",
    "PRIV-003-004": "protect the built-in Administrator and restrict unnecessary Guest access",
    "PRIV-005": "review and restrict unnecessary directory replication rights",
    "LA-001": "restrict unnecessary administrative access to affected systems",
    "LA-002": "restrict unnecessary administrative access to domain controllers",
}


def _join(items: list[str]) -> str:
    if len(items) == 1:
        return items[0]
    if len(items) == 2:
        return " and ".join(items)
    return ", ".join(items[:-1]) + ", and " + items[-1]


def group_findings(findings: list[Finding]) -> list[tuple[str, list[Finding]]]:
    """Group findings by their ID prefix, preserving first-seen topic order."""
    groups: dict[str, list[Finding]] = {}
    for finding in findings:
        prefix, separator, _ = finding.id.partition("-")
        key = prefix if separator else finding.id
        groups.setdefault(key, []).append(finding)
    return list(groups.items())


def group_title(topic: str) -> str:
    return _TOPICS.get(topic, (topic, topic))[0]


def group_introduction(topic: str, findings: list[Finding]) -> str:
    """Summarise related findings without assuming unobserved evidence."""
    observations = []
    impacts = []
    combine_ldap_controls = topic == "LDAP" and {
        "LDAP-001", "LDAP-002",
    }.issubset({finding.id for finding in findings})
    for finding in findings:
        observation, impact = _DETAILS.get(
            finding.id,
            (f"the finding '{finding.title}'", "risks to systems, accounts, or data"),
        )
        if combine_ldap_controls and finding.id in {"LDAP-001", "LDAP-002"}:
            observation = "LDAP signing and channel binding not being enforced"
            impact = "authentication relay or traffic tampering"
        if observation not in observations:
            observations.append(observation)
        if impact not in impacts:
            impacts.append(impact)
    topic_name = _TOPICS.get(topic, (topic, topic))[1]
    observation_text = (
        " as well as ".join(observations)
        if combine_ldap_controls and len(observations) == 2
        and "anonymous LDAP binds" in observations
        else _join(observations)
    )
    return (
        f"The assessment identified multiple {topic_name} observations, including "
        f"{observation_text}.\n\n"
        f"Depending on the circumstances, these observations could contribute to "
        f"{_join(impacts)}."
    )


def group_remediation_introduction(topic: str, findings: list[Finding]) -> str:
    """Introduce actions relevant to the findings in a topic."""
    combine_ldap_controls = topic == "LDAP" and {
        "LDAP-001", "LDAP-002",
    }.issubset({finding.id for finding in findings})
    actions = list(dict.fromkeys(
        "enforce LDAP signing and channel binding"
        if combine_ldap_controls and finding.id in {"LDAP-001", "LDAP-002"}
        else _ACTIONS.get(finding.id, "address the identified findings")
        for finding in findings
    ))
    topic_name = _TOPICS.get(topic, (topic, "security"))[1]
    return (
        f"To address the identified {topic_name} observations, {_join(actions)}.\n\n"
        "Prioritise changes according to risk and operational needs, test compatibility "
        "where appropriate, and verify their effectiveness."
    )
