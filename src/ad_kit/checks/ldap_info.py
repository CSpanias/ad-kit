"""
LDAP information exposure assessment checks.
"""

import re

from ad_kit.checks.ldap import authenticated_ldap_search, ldap_attributes
from ad_kit.core.exceptions import CheckExecutionError

LDAP_SENSITIVE_KEYWORDS = (
    "password",
    "passwd",
    "pwd",
    "secret",
    "credential",
    "token",
    "apikey",
    "api key",
)

LDAP_SENSITIVE_PATTERN = re.compile(
    r"(?<!\w)(?:" + "|".join(re.escape(word) for word in LDAP_SENSITIVE_KEYWORDS) + r")s?(?!\w)",
    re.IGNORECASE,
)

def ldap_info_check(
    dc_ip: str,
    username: str,
    password: str,
    domain: str,
) -> dict:
    """
    Review LDAP attributes for potentially sensitive information exposure.

    Args:
        dc_ip:
            Domain Controller IP address.

        username:
            LDAP username.

        password:
            LDAP password.

        domain:
            Active Directory DNS domain.

    Returns:
        Dictionary containing exposed LDAP attribute values.
    """

    name = "ldap-info"
    rows, _ = authenticated_ldap_search(
        name, dc_ip, domain, username, password,
        "(|(&(objectClass=user)(description=*))(info=*)(userPassword=*)(unixUserPassword=*))",
        [
            "sAMAccountName", "objectClass", "description", "info",
            "userPassword", "unixUserPassword",
        ],
    )
    descriptions: list[dict[str, str]] = []
    info_fields: list[dict[str, str]] = []
    user_passwords: list[str] = []
    unix_passwords: list[str] = []
    try:
        for row in rows:
            attributes = ldap_attributes(row)
            names = attributes.get("samaccountname", [])
            if len(names) != 1 or not names[0]:
                raise ValueError("LDAP returned an object without a unique account name.")
            user = names[0].decode("utf-8")
            classes = [
                value.decode("utf-8").casefold()
                for value in attributes.get("objectclass", [])
            ]
            if attributes.get("description") and not classes:
                raise ValueError("LDAP did not return the object's class.")

            def value_text(values: list[bytes]) -> str:
                decoded: list[str | bytes] = []
                for value in values:
                    try:
                        decoded.append(value.decode("utf-8"))
                    except UnicodeDecodeError:
                        decoded.append(value)
                return str(decoded[0]) if len(decoded) == 1 else str(decoded)

            if "user" in classes and attributes.get("description"):
                descriptions.append({"user": user, "value": value_text(attributes["description"])})
            if attributes.get("info"):
                info_fields.append({"user": user, "value": value_text(attributes["info"])})
            for key, label, output in (
                ("userpassword", "userPassword", user_passwords),
                ("unixuserpassword", "unixUserPassword", unix_passwords),
            ):
                if attributes.get(key):
                    output.append(f"User: {user} {label}: {value_text(attributes[key])}")
    except ValueError as exc:
        message = str(exc).replace(password, "[REDACTED]") if password else str(exc)
        raise CheckExecutionError(name, [], stderr=message) from None

    return {
        "descriptions": descriptions,
        "info_fields": info_fields,
        "user_passwords": user_passwords,
        "unix_passwords": unix_passwords,
    }


def is_sensitive_value(
    value: str,
) -> bool:
    """
    Determine whether an LDAP attribute value contains potentially sensitive 
    information.

    The supplied value is compared against a predefined set of keywords 
    commonly associated with credentials, authentication mechanisms, secrets, 
    infrastructure information, and other sensitive administrative data.

    Args:
        value:
            LDAP attribute value to assess.

    Returns:
        True if the value contains one or more sensitive keywords. Otherwise, 
        False.
    """

    return LDAP_SENSITIVE_PATTERN.search(value) is not None