"""Exposure, stage 4: what holds, moment by moment.

A moment is (day, seq). Requests are ordered by day, then by the order the service
accepted them; scans and amendments draw `seq` from one counter (`next_seq`). A deployment
runs, at a moment, what its last scan up to that moment reported. An advisory has, at a
moment, the ranges of its last amendment up to it, or those it was published with, and
covers nothing before its publication or after its withdrawal.

A publication is taken as the first moment of its day and a withdrawal as the last.
Neither can interrupt an exposure within a day (nothing holds before a publication and
nothing after a withdrawal), so every end-of-day read is the same either way; the only
difference is an exposure that would open and close within one day, which no read shows
and which is not kept.

`intervals` works out every exposure of one deployment from its scans and the history of
the advisories on the packages it ran: service.py rebuilds a deployment with it when a scan
arrives late, and history.py uses it to read a day as known at the end of an earlier day.
"""
from __future__ import annotations

import json

import versions

BANDS = ((90, 7), (70, 30), (40, 90), (0, 180))       # spec §9: severity floor, days to fix
FIRST, LAST = 0, 1 << 62                              # a publication's and a withdrawal's seq


def days_to_fix(severity: int) -> int:
    return next(days for floor, days in BANDS if severity >= floor)


def ranges_of(text: str, ecosystem: str) -> list:
    """Stored ranges as (introduced, fixed) keys in the advisory's ecosystem."""
    return [(None if r["introduced"] is None else versions.key(ecosystem, r["introduced"]),
             None if r["fixed"] is None else versions.key(ecosystem, r["fixed"]))
            for r in json.loads(text)]


def next_seq(conn) -> int:
    """The next moment's seq: one past every scan's and amendment's."""
    row = conn.execute("SELECT max(s) FROM (SELECT max(seq) AS s FROM scans "
                       "UNION ALL SELECT max(seq) FROM amendments)").fetchone()
    return (row[0] or 0) + 1


def scans_of(conn, deployment_id: str, upto=None, known=None) -> list:
    """[(day, seq, {(ecosystem, package): version text})] in moment order; only scans dated
    at most `upto`, and only those accepted while the highest accepted day was at most
    `known` (that is, before the first request dated after it)."""
    found = []
    for day, seq, packages, noted in conn.execute(
            "SELECT day, seq, packages, noted FROM scans WHERE deployment_id = ?",
            (deployment_id,)):
        day = int(day)
        if (upto is None or day <= upto) and (known is None or int(noted) <= known):
            found.append((day, seq, packages))
    found.sort(key=lambda scan: scan[:2])
    return [(day, seq, {(item.get("ecosystem", "plain"), item["package"]): item["version"]
                        for item in json.loads(packages)}) for day, seq, packages in found]


def _revisions(conn, ecosystem: str, package: str, upto) -> list:
    """[(advisory_id, [(day, seq, ranges keys or None)])] for the advisories of a package."""
    found = []
    for advisory_id, published, first, withdrawn in conn.execute(
            "SELECT advisory_id, published_day, published_ranges, withdrawn_day "
            "FROM advisories WHERE ecosystem = ? AND package = ? ORDER BY advisory_id",
            (ecosystem, package)).fetchall():
        published = int(published)
        if upto is not None and published > upto:
            continue
        events = [(published, FIRST, ranges_of(first, ecosystem))]
        for day, seq, ranges in conn.execute(
                "SELECT day, seq, ranges FROM amendments WHERE advisory_id = ?",
                (advisory_id,)):
            if upto is None or int(day) <= upto:
                events.append((int(day), seq, ranges_of(ranges, ecosystem)))
        if withdrawn is not None and (upto is None or int(withdrawn) <= upto):
            events.append((int(withdrawn), LAST, None))
        found.append((advisory_id, events))
    return found


def intervals(conn, deployment_id: str, upto=None, known=None, cache=None) -> list:
    """Every exposure of a deployment over the moments dated at most `upto` (all when None),
    from the scans `scans_of` keeps: [(advisory_id, ecosystem, package, opened_day,
    closed_day or None, version text)], the version being the last it ran while exposed.
    `cache`, a dict, keeps each package's advisory history across calls of one read."""
    cache = {} if cache is None else cache
    scans = scans_of(conn, deployment_id, upto, known)
    packages = sorted({p for _day, _seq, running in scans for p in running})
    found = []
    keys: dict = {}
    for ecosystem, package in packages:
        runs, last = [], ()
        for day, seq, running in scans:
            version = running.get((ecosystem, package))
            if version != last:
                runs.append((day, seq, False, version))
                last = version
        if (ecosystem, package, upto) not in cache:
            cache[(ecosystem, package, upto)] = _revisions(conn, ecosystem, package, upto)
        for advisory_id, revisions in cache[(ecosystem, package, upto)]:
            moments = runs + [(day, seq, True, ranges) for day, seq, ranges in revisions]
            moments.sort(key=lambda m: m[:2])
            ranges = version = start = shown = None
            for day, _seq, revision, value in moments:
                if revision:
                    ranges = value
                else:
                    version = value
                holds = False
                if version is not None and ranges is not None:
                    at = keys.get((ecosystem, version))
                    if at is None:
                        at = keys[(ecosystem, version)] = versions.key(ecosystem, version)
                    holds = versions.inside(at, ranges)
                if holds:
                    shown = version
                    if start is None:
                        start = day
                elif start is not None:
                    if day > start:
                        found.append((advisory_id, ecosystem, package, start, day, shown))
                    start = None
            if start is not None:
                found.append((advisory_id, ecosystem, package, start, None, shown))
    return found


def rebuild(conn, deployment_id: str) -> None:
    """Work out a deployment's exposures again from its first scan (a late scan has
    changed what it ran on earlier days) and store them as the open and closed ones."""
    severity = dict(conn.execute("SELECT advisory_id, severity FROM advisories"))
    conn.execute("DELETE FROM exposures WHERE deployment_id = ?", (deployment_id,))
    conn.execute("DELETE FROM closed_exposures WHERE deployment_id = ?", (deployment_id,))
    for advisory_id, ecosystem, package, opened, closed, version in \
            intervals(conn, deployment_id):
        fix_by = str(opened + days_to_fix(severity[advisory_id]))
        if closed is None:
            conn.execute("INSERT INTO exposures (deployment_id, advisory_id, ecosystem, "
                         "package, version, opened_day, fix_by) VALUES (?, ?, ?, ?, ?, ?, ?)",
                         (deployment_id, advisory_id, ecosystem, package, version,
                          str(opened), fix_by))
        else:
            conn.execute("INSERT INTO closed_exposures (deployment_id, advisory_id, ecosystem, "
                         "package, version, opened_day, fix_by, closed_day) "
                         "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                         (deployment_id, advisory_id, ecosystem, package, version,
                          str(opened), fix_by, str(closed)))


def open_at(conn, deployment_id: str, day: int, known=None, cache=None) -> list:
    """[(advisory_id, ecosystem, package, opened_day)] open at the end of `day`, as known at
    the end of day `known` (everything known now when None)."""
    return [(a, e, p, opened) for a, e, p, opened, closed, _v in
            intervals(conn, deployment_id, day, known, cache) if closed is None]
