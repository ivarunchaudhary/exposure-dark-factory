"""Take over a stage-3 export into stage-4 tables.

Unsigned: the stage-3 image key is not this image's, so the checksum is checked
for syntax only. Cached response text is copied unchanged and must still match a
stored record. Advisories were never amended or withdrawn, and there are no
acceptances. as_of_floor, when present, is kept and still bounds historical as_of
reads. predecessor_floor is separate: the document's highest accepted day. After
restore it refuses a scan before that day and a known below it. Open and closed
exposure rows are copied, not recomputed. Sequence numbers are restored as exported;
a later event, including a scan on the floor day, takes a higher sequence and so
follows every predecessor event of that day.

Restore contract for Builder (stage-4 TABLES / SCHEMA):

- Every stage-3 table and column stays, in this order.
- advisories gains amended_day, withdrawn_day (both null), flagged_day
  (copied from exploited_day), published_ranges (copied from ranges) and
  published_severity (copied from severity). Current ranges and severity stay.
- scans gains noted, the scan's own day on takeover.
- amendments (seq, advisory_id, day, ranges, severity) is empty. A later seq is
  one past the maximum of scans.seq and amendments.seq.
- acceptances (seq, deployment_id, advisory_id, from_day, until_day) is empty.
- meta names are day, plus as_of_floor when the export had one, plus
  predecessor_floor (the highest accepted day).
- Call upgrade() on stage-3 tables from version 1 (after migration_stage2.upgrade)
  and version 2 (after from_stage_2) as well as version 3.
"""
from __future__ import annotations

import json
import re

import migration
import migration_stage2
import versions

STAGE_3_VERSION = 3
FORMAT = "exposure-state"

COLUMNS = {
    "meta": ("name", "value"),
    "tokens": ("token", "caller", "active"),
    "teams": ("team_id",),
    "deployments": ("deployment_id", "team_id", "criticality", "windows", "last_scan_day",
                    "first_criticality", "first_windows"),
    "running": ("deployment_id", "ecosystem", "package", "version"),
    "scans": ("seq", "deployment_id", "day", "packages"),
    "changes": ("seq", "deployment_id", "day", "criticality", "windows"),
    "grants": ("seq", "caller", "token", "day"),
    "releases": ("ecosystem", "package", "version", "identity", "day", "requires"),
    "yanks": ("ecosystem", "package", "identity", "day"),
    "freezes": ("seq", "deployment_id", "start", "until", "day"),
    "advisories": ("advisory_id", "ecosystem", "package", "ranges", "severity", "likelihood",
                   "published_day", "exploited_day"),
    "exposures": ("deployment_id", "advisory_id", "ecosystem", "package", "version",
                  "opened_day", "fix_by"),
    "closed_exposures": ("seq", "deployment_id", "advisory_id", "ecosystem", "package",
                         "version", "opened_day", "fix_by", "closed_day"),
    "plans": ("day", "slots", "upgrades"),
    "responses": ("caller", "idem_key", "path", "body", "status", "response"),
}
KINDS = {
    "meta": "tt", "tokens": "tti", "teams": "t",
    "deployments": ("t", "t", "i", "j", "d?", "i", "j"),
    "running": "tttt", "scans": ("i", "t", "d", "j"), "changes": ("i", "t", "d", "i?", "j?"),
    "grants": ("i", "t", "t", "d"), "releases": ("t", "t", "t", "j", "d", "j"),
    "yanks": ("t", "t", "j", "d"), "freezes": ("i", "t", "d", "d", "d"),
    "advisories": ("t", "t", "t", "j", "i", "i", "d", "d?"),
    "exposures": ("t", "t", "t", "t", "t", "d", "d"),
    "closed_exposures": ("i", "t", "t", "t", "t", "t", "d", "d", "d"),
    "plans": ("d", "i", "j"), "responses": ("t", "t", "t", "j", "i", "j"),
}
EXTRA = {
    "amendments": ("seq", "advisory_id", "day", "ranges", "severity"),
    "acceptances": ("seq", "deployment_id", "advisory_id", "from_day", "until_day"),
}
ADVISORY_TAIL = ("amended_day", "withdrawn_day", "flagged_day", "published_ranges",
                 "published_severity")


class Unfit(Exception):
    """The document is not a stage-3 export this service can take over."""


def from_stage_3(document: dict) -> dict:
    """Validate a stage-3 document and return stage-4 tables. Raises Unfit."""
    try:
        tables = _checked(document)
    except Unfit:
        raise
    except (TypeError, ValueError, KeyError, AttributeError, IndexError, RecursionError,
            UnicodeError):
        raise Unfit("the state does not hold together") from None
    return upgrade(tables)


def upgrade(tables3: dict) -> dict:
    """Stage-3 tables to the stage-4 columns Builder restores."""
    tables = {name: [list(row) for row in rows] for name, rows in tables3.items()}
    tables["advisories"] = [
        list(row) + [None, None, row[7], row[3], row[4]] for row in tables["advisories"]]
    tables["scans"] = [list(row) + [row[2]] for row in tables["scans"]]
    tables["amendments"] = []
    tables["acceptances"] = []
    day = next(row[1] for row in tables["meta"] if row[0] == "day")
    if not any(row[0] == "predecessor_floor" for row in tables["meta"]):
        tables["meta"].append(["predecessor_floor", day])
    tables["meta"].sort(key=lambda row: row[0])
    return tables


def need(condition, message: str) -> None:
    if not condition:
        raise Unfit(message)


def _checked(document: dict) -> dict:
    need(isinstance(document, dict), "not a document")
    need(set(document) == {"format", "version", "tables", "checksum"}, "not a stage-3 document")
    need(document["format"] == FORMAT and type(document["version"]) is int and
         document["version"] == STAGE_3_VERSION, "not a stage-3 document")
    need(isinstance(document["checksum"], str) and
         re.fullmatch(r"[0-9a-f]{64}", document["checksum"], re.ASCII), "a malformed checksum")
    tables = document["tables"]
    need(isinstance(tables, dict) and set(tables) == set(COLUMNS), "not the stage-3 tables")
    for table, columns in COLUMNS.items():
        rows = tables[table]
        need(isinstance(rows, list) and all(
            isinstance(row, list) and len(row) == len(columns) and
            all(migration._cell_ok(cell, kind) for cell, kind in zip(row, KINDS[table]))
            for row in rows), f"malformed {table} rows")
    names = [row[0] for row in tables["meta"]]
    need(names in (["day"], ["as_of_floor", "day"]), "meta is not a stage-3 day")
    for row in tables["meta"]:
        need(re.fullmatch(r"0|[1-9][0-9]*", row[1]), "a meta day is not a day")
    today = int(next(row[1] for row in tables["meta"] if row[0] == "day"))
    floor = next((int(row[1]) for row in tables["meta"] if row[0] == "as_of_floor"), None)
    need(floor is None or floor <= today, "as_of_floor is after the highest accepted day")
    _stage3(tables)
    projected = _project(tables)
    try:
        migration_stage2._consistent(projected, today)
    except migration_stage2.Unfit as error:
        raise Unfit(str(error)) from None
    _requires(tables)
    return tables


def _project(tables: dict) -> dict:
    """Stage-2 column widths so the predecessor replay checks still apply."""
    projected = {name: [list(row) for row in rows] for name, rows in tables.items()}
    projected["deployments"] = [row[:5] for row in projected["deployments"]]
    projected["releases"] = [row[:5] for row in projected["releases"]]
    projected["meta"] = [row for row in projected["meta"] if row[0] == "day"]
    return projected


def _stage3(tables: dict) -> None:
    floor = next((int(row[1]) for row in tables["meta"] if row[0] == "as_of_floor"), None)
    changes = {}
    for _seq, deployment_id, day, criticality, windows in tables["changes"]:
        changes.setdefault(deployment_id, []).append(
            (int(day), criticality, None if windows is None else json.loads(windows)))
    for row in tables["deployments"]:
        _first(row, changes.get(row[0], []), floor)
    for ecosystem, package, _version, _identity, _day, requires in tables["releases"]:
        _requires_list(json.loads(requires), ecosystem, package)


def _windows(value) -> list:
    need(isinstance(value, list) and value, "windows must be a non-empty list")
    for day in value:
        need(type(day) is int and 0 <= day <= 6, "a window is not a day of the week")
    need(len(set(value)) == len(value), "windows must be distinct")
    return list(value)


def _first(row, changes: list, floor: int | None) -> None:
    """first_* is the reset shape. Replay it only where the floor leaves the chain visible."""
    need(type(row[5]) is int and 1 <= row[5] <= 5, "first criticality is out of range")
    first_windows = _windows(json.loads(row[6]))
    current_windows = _windows(json.loads(row[3]))
    # A Stage 3 service can import Stage 2 on day F and change the deployment on F.
    # Same-day predecessor events may already be inside first_*, so do not replay them.
    visible = [item for item in changes if floor is None or item[0] >= floor]
    if not any(item[1] is not None for item in visible):
        need(row[2] == row[5], "criticality changed without a recorded change")
    if not any(item[2] is not None for item in visible):
        need(current_windows == first_windows, "windows changed without a recorded change")
    if floor is None:
        criticality, windows = row[5], first_windows
        for _day, new_crit, new_windows in changes:
            if new_crit is not None:
                need(type(new_crit) is int and 1 <= new_crit <= 5, "criticality is out of range")
                criticality = new_crit
            if new_windows is not None:
                windows = _windows(new_windows)
        need(criticality == row[2] and windows == current_windows,
             "first values do not replay to the deployment")


def _fields(obj, required: tuple, optional: tuple = ()) -> None:
    need(isinstance(obj, dict) and set(obj) <= set(required) | set(optional) and
         set(required) <= set(obj), "a requirement has the wrong fields")


def _requires_list(value, ecosystem: str, package: str) -> None:
    need(ecosystem in versions.ECOSYSTEMS, "a release names no ecosystem")
    need(isinstance(value, list) and len(value) <= 10, "requires must be a list of at most 10")
    named = set()
    for one in value:
        _fields(one, ("package", "range"))
        need(isinstance(one["package"], str) and migration.PACKAGE.fullmatch(one["package"]),
             "package is not a package name")
        need(one["package"] != package, "a release cannot require its own package")
        need(one["package"] not in named, "a package is required twice")
        named.add(one["package"])
        span = one["range"]
        _fields(span, ("introduced", "fixed"))
        low = high = None
        if span["introduced"] is not None:
            need(isinstance(span["introduced"], str), "introduced is not a version")
            low = versions.key(ecosystem, span["introduced"])
        if span["fixed"] is not None:
            need(isinstance(span["fixed"], str), "fixed is not a version")
            high = versions.key(ecosystem, span["fixed"])
        need(low is None or high is None or low < high, "introduced must be older than fixed")


def _requires(tables: dict) -> None:
    """A cached release success matches its request and the stored requires, as typed JSON."""
    stored = {(row[0], row[1], row[2]): json.loads(row[5]) for row in tables["releases"]}
    for caller, _key, path, body, status, response in tables["responses"]:
        if path != "/releases" or status != 201:
            continue
        request, answer = json.loads(body), json.loads(response)
        need(isinstance(request, dict) and isinstance(answer, dict),
             "a release success is not an object")
        record = answer.get("release", {})
        need(isinstance(record, dict), "a release success is not an object")
        ecosystem = record.get("ecosystem", request.get("ecosystem", "plain"))
        package, version = record.get("package"), record.get("version")
        got = stored.get((ecosystem, package, version))
        asked = request.get("requires", [])
        answered = record.get("requires", [])
        need(got is not None and migration.canonical(answered) == migration.canonical(got) and
             migration.canonical(answered) == migration.canonical(asked),
             "a release success does not match its stored requirements")
        need(caller == "feed", "a release success was made by a caller its route refuses")
