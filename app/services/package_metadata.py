"""Inventory metadata only. Run with JSON lines on stdin to summarize packaging hints."""

import json
import re
import sys
from collections import Counter

DEB = re.compile(r"(?:(\d+):)?([0-9][A-Za-z0-9.+:~-]*)")
HINTS = {
    "pgdg": r"(?:^|[.+~])pgdg\d",
    "ppa": r"(?:^|[.+~])ppa\d",
    "ubuntu": r"ubuntu\d",
    "debian": r"(?:^|[.+~])deb\d+u\d",
}


def describe_package(name: str, version: str, family: str, *, source: str = "", origin: str = "") -> dict:
    """Keep binary and declared source names separate. Suffixes do not prove repository origin."""
    data: dict[str, object] = dict(name=name, version=version, source=source or None, origin=origin or None,
                upstream=None, revision=None, epoch=None, hints=[], backport_hint=None)
    if family != "deb":
        return data
    match = DEB.fullmatch(version)
    if not match or (":" in match[2] and not match[1]):
        return data
    upstream, separator, revision = match[2].rpartition("-")
    if separator and not re.fullmatch(r"[A-Za-z0-9+.~]+", revision):
        return data
    data.update(epoch=match[1] or "0", upstream=upstream if separator else match[2],
                revision=revision if separator else None,
                hints=[label for label, pattern in HINTS.items() if re.search(pattern, match[2], re.I)],
                backport_hint=bool(re.search(r"[~+]bpo\d+|~backport", match[2], re.I)))
    return data


def summarize(rows):
    counts: Counter[str] = Counter()
    for row in rows:
        item = describe_package(**row)
        counts["total"] += 1
        counts["parsed" if item["upstream"] else "unparsed"] += 1
        counts["declared_origin"] += bool(item["origin"])
        counts["declared_source"] += bool(item["source"])
        counts["backport_marker"] += bool(item["backport_hint"])
        counts.update(item["hints"])
    return dict(counts)


if __name__ == "__main__":
    print(json.dumps(summarize(json.loads(line) for line in sys.stdin if line.strip())))
