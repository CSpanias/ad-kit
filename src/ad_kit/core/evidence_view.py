"""
Helpers that condense raw check evidence for the HTML screenshot sections.

The terminal output and the saved evidence files are never changed; these
helpers only shape the text shown in report screenshots.
"""

import re
from collections.abc import Callable

LIST_LIMIT = 5


def redact_roast_hashes(text: str) -> str:
    """Redact roast hashes, retaining AS-REP principals and three hash characters."""
    text = re.sub(
        r"(\$krb5asrep\$\d+\$[^:\r\n]+:)([^\r\n]*)",
        lambda match: (
            match.group(1) + match.group(2).partition("[REDACTED]")[0][:3] + "[REDACTED]"
        ),
        text,
        flags=re.IGNORECASE,
    )
    return re.sub(
        r"(\$krb5tgs\$\d+\$)[^\r\n]*",
        r"\1[REDACTED]",
        text,
        flags=re.IGNORECASE,
    )


def _more(count: int, indent: str = "  ") -> str:
    return f"{indent}(+{count} more)"


def cap_listing(output: str, limit: int = LIST_LIMIT) -> str:
    """Limit each indented list (for example Shares: or Users:) to ``limit`` rows."""
    lines = output.split("\n")
    result: list[str] = []
    index = 0
    while index < len(lines):
        result.append(lines[index])
        if not lines[index].endswith(":") or lines[index].startswith(" "):
            index += 1
            continue
        end = index + 1
        while end < len(lines) and lines[end].startswith("  "):
            end += 1
        items = lines[index + 1:end]
        if len(items) > limit:
            result.extend(items[:limit - 1])
            result.append(_more(len(items) - limit + 1))
        else:
            result.extend(items)
        index = end
    return "\n".join(result)


def omit_denied_smb_enumeration(output: str) -> str:
    """Omit explicitly denied enumeration probes from a screenshot sample."""
    sections = re.split(
        r"(?=^Method: (?:SRVS RPC share-name|SAMR RPC account) enumeration$)",
        output,
        flags=re.MULTILINE,
    )
    denied = {"Result: share enumeration denied", "Result: user enumeration denied"}
    return "".join(
        section for section in sections
        if not any(line in denied for line in section.splitlines())
    ).rstrip()


def _ldap_blocks(text: str) -> tuple[list[str], list[list[str]], list[str]]:
    header: list[str] = []
    blocks: list[list[str]] = []
    footer: list[str] = []
    for line in text.split("\n"):
        if line.startswith("Object: "):
            blocks.append([line])
        elif blocks and line.startswith("  "):
            blocks[-1].append(line)
        elif blocks:
            footer.append(line)
        else:
            header.append(line)
    return header, blocks, footer


def ldap_attribute_line(attribute: str, value: str) -> str:
    """Regex matching an authenticated-LDAP evidence line for one attribute value."""
    return rf"^  {re.escape(attribute)}: {re.escape(ascii(value))}$"


def select_ldap_objects(
    text: str,
    attribute: str,
    values: list[str] | tuple[str, ...] | set[str],
    *,
    limit: int = LIST_LIMIT,
    keep_header: bool = True,
) -> str:
    """Keep only LDAP objects whose attribute equals one of the values."""
    wanted = {ascii(value).casefold() for value in values}
    prefix = f"  {attribute.casefold()}: "
    header, blocks, footer = _ldap_blocks(text)
    selected = [
        block for block in blocks
        if any(
            line.casefold().startswith(prefix) and line[len(prefix):].casefold() in wanted
            for line in block
        )
    ]
    return _render_objects(header if keep_header else [], selected, footer, limit)


def select_ldap_flag_objects(
    text: str, attribute: str, value: str, *, limit: int = LIST_LIMIT, noun: str = "objects"
) -> str:
    """Keep only LDAP objects that carry an attribute with exactly the given value."""
    line_text = f"  {attribute}: {ascii(value)}".casefold()
    header, blocks, footer = _ldap_blocks(text)
    selected = [block for block in blocks if any(line.casefold() == line_text for line in block)]
    return _render_objects(header, selected, footer, limit, noun)


def sample_ldap_objects(text: str, shown: int = 3) -> str:
    """Show the request lines and the first few LDAP objects, then count the rest."""
    header, blocks, footer = _ldap_blocks(text)
    lines = [*header]
    for block in blocks[:shown]:
        lines.extend(block)
    if len(blocks) > shown:
        lines.append(f"(+{len(blocks) - shown} more objects)")
    lines.extend(footer)
    return "\n".join(lines)


def ldap_header(text: str) -> str:
    """Return only the request lines of authenticated-LDAP evidence."""
    header, _, _ = _ldap_blocks(text)
    return "\n".join(header)


def _render_objects(
    header: list[str], selected: list[list[str]], footer: list[str], limit: int,
    noun: str = "objects",
) -> str:
    shown = selected
    omitted = 0
    if len(selected) > limit:
        shown = selected[:limit - 1]
        omitted = len(selected) - len(shown)
    lines = [*header]
    for block in shown:
        lines.extend(block)
    if omitted:
        lines.append(f"(+{omitted} more {noun})")
    lines.extend(footer)
    return "\n".join(lines)


def trim_repeated_attribute(text: str, attribute: str, keep: int = 1) -> str:
    """Collapse consecutive repeated ``attribute:`` lines to the first ``keep`` values.

    Multi-valued attributes such as ``objectClass`` list every inherited class
    (for example ``top``, ``person``, ``organizationalPerson``, ``user``) on
    its own line; keeping only the first few with a summarised remainder stops
    the repeated values from dominating a screenshot.
    """
    prefix = f"  {attribute}: "
    lines = text.split("\n")
    result: list[str] = []
    index = 0
    while index < len(lines):
        line = lines[index]
        if not line.startswith(prefix):
            result.append(line)
            index += 1
            continue
        end = index
        while end < len(lines) and lines[end].startswith(prefix):
            end += 1
        run = lines[index:end]
        result.extend(run[:keep])
        omitted = len(run) - keep
        if omitted > 0:
            result.append(_more(omitted))
        index = end
    return "\n".join(result)


def condense_groups(
    text: str, groups: list[str], members: list[str] | None = None, *,
    limit: int = LIST_LIMIT, only_with_members: bool = False,
) -> str:
    """Keep the requested ``Group:`` lines and, optionally, only the listed members."""
    wanted_groups = {group.casefold() for group in groups}
    wanted_members = {ascii(member).casefold() for member in members or []}
    result: list[str] = []
    lines = text.split("\n")
    index = 0
    while index < len(lines):
        line = lines[index]
        match = re.match(r"^Group: (.+?); members: \d+$", line)
        if not match:
            index += 1
            continue
        end = index + 1
        while end < len(lines) and lines[end].startswith("  "):
            end += 1
        kept = [item for item in lines[index + 1:end] if item.strip().casefold() in wanted_members]
        if match.group(1).casefold() in wanted_groups and (kept or not only_with_members):
            result.append(line)
            result.extend(kept[:limit])
            hidden = len(kept) - len(kept[:limit])
            if hidden > 0:
                result.append(_more(hidden))
        index = end
    return "\n".join(result)


def select_aces(text: str, matches: Callable[[str], bool]) -> str:
    """Keep only the matching ACE blocks of a dacledit read."""
    start = re.compile(r"ACE\[\s*\d+\s*\]\s+info", re.IGNORECASE)
    lines = text.split("\n")
    starts = [index for index, line in enumerate(lines) if start.search(line)]
    if not starts:
        return text
    result = lines[:starts[0]]
    for position, first in enumerate(starts):
        last = starts[position + 1] if position + 1 < len(starts) else len(lines)
        block = lines[first:last]
        if matches("\n".join(block)):
            result.extend(block)
    return "\n".join(result)


def select_certipy_blocks(text: str, names: list[str]) -> str:
    """Keep only the certipy Template/CA blocks for the named objects."""
    wanted = {name.casefold() for name in names}
    start = re.compile(r"^\s*(?:Template Name|CA Name)\s*:\s*(.+?)\s*$", re.IGNORECASE)
    lines = text.split("\n")
    starts = [index for index, line in enumerate(lines) if start.match(line)]
    if not starts:
        return text
    result = lines[:starts[0]]
    while result and re.fullmatch(r"\s*(?:\d+|Certificate (?:Authorities|Templates))?\s*", result[-1]):
        result.pop()
    for position, first in enumerate(starts):
        last = starts[position + 1] if position + 1 < len(starts) else len(lines)
        block = lines[first:last]
        while block and re.fullmatch(
            r"\s*(?:\d+|Certificate (?:Authorities|Templates))?\s*", block[-1]
        ):
            block.pop()
        match = start.match(lines[first])
        if match and match.group(1).casefold() in wanted:
            result.append("")
            result.extend(block)
    return "\n".join(result)
