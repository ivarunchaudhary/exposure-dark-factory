"""Exposure, stage 4: the domain service behind the HTTP API.

The HTTP layer (server.py) owns the socket, the SQLite connection and the per-request
transaction. This module owns everything else:

    init_db(conn)                                    create the schema (safe on every start)
    handle(conn, method, target, headers, raw_body)  -> (status, JSON-compatible object | None)

Every piece of state lives in SQLite, so a response, once committed, survives a restart.
Days are stored as decimal TEXT: the spec makes them unbounded integers and SQLite's
INTEGER stops at 2**63 - 1. Python does the arithmetic exactly.

Stage 2 puts every package in an ecosystem (`versions.py` writes and orders its versions),
lets upgrades of one non-plain package to one version share a slot, adds yanks and freezes,
and takes over a stage-1 export (`migration.py`).

Stage 3 lets a release require versions of other packages of its ecosystem
(`dependencies.py`), names on every exposure the top-level packages that bring it in, keeps
every plan's upgrades of a deployment consistent with those requirements, reads the past
(`history.py`) and takes over a stage-2 export (`migration_stage2.py`).

Stage 4 lets the feed amend and withdraw advisories and flag an exploit late, lets a scan
arrive up to 14 days late, reads a day as it was known at the end of a later one, lets
teams accept the risk of an exposure until a day, and takes over a stage-3 export
(`migration_stage3.py`). Exposures are worked out moment by moment (`timeline.py`): a
late scan rebuilds its deployment's exposures; every other change applies at the moment
it is accepted, which follows every moment already known.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
import re
import secrets
import sqlite3
import tempfile
import heapq
from bisect import bisect_left
from urllib.parse import parse_qsl, unquote, urlsplit

import dependencies
import history
import migration
import migration_stage2
import migration_stage3
import timeline
import versions
from versions import ECOSYSTEMS

# --- the rules as constants --------------------------------------------------------------

PACKAGE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
IDENT = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
BANDS = ((90, 7), (70, 30), (40, 90), (0, 180))       # spec §9: severity floor, days to fix
EXPLOITED, OVERDUE = 10, 5                            # spec §11
EXPORT_FORMAT, EXPORT_VERSION = "exposure-state", 4   # 1-3: a stage-1, -2 or -3 export
LATE = 14                                             # stage 4: days a scan may lag
# The image build writes a random signing key here (Platform's Dockerfile); it is shared by
# every container of that image and appears in neither the repository nor the API. A run
# outside the image creates its own key once, outside the repository, and keeps it.
KEY_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".exposure-export-key")
LOCAL_KEY_FILE = os.path.join(tempfile.gettempdir(), "exposure-stage-4-export-key")

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (name TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS tokens (
    token TEXT PRIMARY KEY, caller TEXT NOT NULL, active INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS tokens_caller ON tokens (caller, active);
CREATE TABLE IF NOT EXISTS teams (team_id TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS deployments (
    deployment_id TEXT PRIMARY KEY, team_id TEXT NOT NULL, criticality INTEGER NOT NULL,
    windows TEXT NOT NULL, last_scan_day TEXT, first_criticality INTEGER NOT NULL,
    first_windows TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS deployments_team ON deployments (team_id, deployment_id);
CREATE TABLE IF NOT EXISTS running (
    deployment_id TEXT NOT NULL, ecosystem TEXT NOT NULL, package TEXT NOT NULL,
    version TEXT NOT NULL, PRIMARY KEY (deployment_id, ecosystem, package));
CREATE INDEX IF NOT EXISTS running_package ON running (ecosystem, package);
CREATE TABLE IF NOT EXISTS scans (
    seq INTEGER PRIMARY KEY, deployment_id TEXT NOT NULL, day TEXT NOT NULL,
    packages TEXT NOT NULL, noted TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS changes (
    seq INTEGER PRIMARY KEY, deployment_id TEXT NOT NULL, day TEXT NOT NULL,
    criticality INTEGER, windows TEXT);
CREATE TABLE IF NOT EXISTS grants (
    seq INTEGER PRIMARY KEY, caller TEXT NOT NULL, token TEXT NOT NULL, day TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS releases (
    ecosystem TEXT NOT NULL, package TEXT NOT NULL, version TEXT NOT NULL,
    identity TEXT NOT NULL, day TEXT NOT NULL, requires TEXT NOT NULL DEFAULT '[]',
    PRIMARY KEY (ecosystem, package, identity));
CREATE TABLE IF NOT EXISTS yanks (
    ecosystem TEXT NOT NULL, package TEXT NOT NULL, identity TEXT NOT NULL,
    day TEXT NOT NULL, PRIMARY KEY (ecosystem, package, identity));
CREATE TABLE IF NOT EXISTS freezes (
    seq INTEGER PRIMARY KEY, deployment_id TEXT NOT NULL, start TEXT NOT NULL,
    until TEXT NOT NULL, day TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS freezes_deployment ON freezes (deployment_id);
CREATE INDEX IF NOT EXISTS scans_deployment ON scans (deployment_id, seq);
CREATE INDEX IF NOT EXISTS changes_deployment ON changes (deployment_id, seq);
CREATE TABLE IF NOT EXISTS advisories (
    advisory_id TEXT PRIMARY KEY, ecosystem TEXT NOT NULL, package TEXT NOT NULL,
    ranges TEXT NOT NULL, severity INTEGER NOT NULL, likelihood INTEGER NOT NULL,
    published_day TEXT NOT NULL, exploited_day TEXT, amended_day TEXT, withdrawn_day TEXT,
    flagged_day TEXT, published_ranges TEXT NOT NULL, published_severity INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS advisories_package ON advisories (ecosystem, package);
CREATE TABLE IF NOT EXISTS amendments (
    seq INTEGER PRIMARY KEY, advisory_id TEXT NOT NULL, day TEXT NOT NULL,
    ranges TEXT NOT NULL, severity INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS amendments_advisory ON amendments (advisory_id, seq);
CREATE TABLE IF NOT EXISTS acceptances (
    seq INTEGER PRIMARY KEY, deployment_id TEXT NOT NULL, advisory_id TEXT NOT NULL,
    from_day TEXT NOT NULL, until_day TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS acceptances_pair ON acceptances (deployment_id, advisory_id);
CREATE TABLE IF NOT EXISTS exposures (
    deployment_id TEXT NOT NULL, advisory_id TEXT NOT NULL, ecosystem TEXT NOT NULL,
    package TEXT NOT NULL, version TEXT NOT NULL, opened_day TEXT NOT NULL,
    fix_by TEXT NOT NULL, PRIMARY KEY (deployment_id, advisory_id));
CREATE INDEX IF NOT EXISTS exposures_advisory ON exposures (advisory_id);
CREATE TABLE IF NOT EXISTS closed_exposures (
    seq INTEGER PRIMARY KEY, deployment_id TEXT NOT NULL, advisory_id TEXT NOT NULL,
    ecosystem TEXT NOT NULL, package TEXT NOT NULL, version TEXT NOT NULL,
    opened_day TEXT NOT NULL, fix_by TEXT NOT NULL, closed_day TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS closed_deployment ON closed_exposures (deployment_id, advisory_id);
CREATE TABLE IF NOT EXISTS plans (
    day TEXT PRIMARY KEY, slots INTEGER NOT NULL, upgrades TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS responses (
    caller TEXT NOT NULL, idem_key TEXT NOT NULL, path TEXT NOT NULL, body TEXT NOT NULL,
    status INTEGER NOT NULL, response TEXT NOT NULL, PRIMARY KEY (caller, idem_key));
"""

# Every table, its columns in a fixed order: what an export carries and an import restores.
TABLES = {
    "meta": ("name", "value"),
    "tokens": ("token", "caller", "active"),
    "teams": ("team_id",),
    "deployments": ("deployment_id", "team_id", "criticality", "windows", "last_scan_day",
                    "first_criticality", "first_windows"),
    "running": ("deployment_id", "ecosystem", "package", "version"),
    "scans": ("seq", "deployment_id", "day", "packages", "noted"),
    "changes": ("seq", "deployment_id", "day", "criticality", "windows"),
    "grants": ("seq", "caller", "token", "day"),
    "releases": ("ecosystem", "package", "version", "identity", "day", "requires"),
    "yanks": ("ecosystem", "package", "identity", "day"),
    "freezes": ("seq", "deployment_id", "start", "until", "day"),
    "advisories": ("advisory_id", "ecosystem", "package", "ranges", "severity", "likelihood",
                   "published_day", "exploited_day", "amended_day", "withdrawn_day",
                   "flagged_day", "published_ranges", "published_severity"),
    "amendments": ("seq", "advisory_id", "day", "ranges", "severity"),
    "acceptances": ("seq", "deployment_id", "advisory_id", "from_day", "until_day"),
    "exposures": ("deployment_id", "advisory_id", "ecosystem", "package", "version",
                  "opened_day", "fix_by"),
    "closed_exposures": ("seq", "deployment_id", "advisory_id", "ecosystem", "package",
                         "version", "opened_day", "fix_by", "closed_day"),
    "plans": ("day", "slots", "upgrades"),
    "responses": ("caller", "idem_key", "path", "body", "status", "response"),
}


def init_db(conn) -> None:
    """Create the schema if it is missing. Leaves existing state untouched."""
    for statement in SCHEMA.split(";"):
        if statement.strip():
            conn.execute(statement)
    if conn.execute("SELECT 1 FROM meta WHERE name = 'day'").fetchone() is None:
        conn.execute("INSERT INTO meta (name, value) VALUES ('day', '0')")


# --- errors and small helpers --------------------------------------------------------------

class Refusal(Exception):
    """A response other than success: status, code and message."""

    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message

    def answer(self) -> tuple[int, dict]:
        return self.status, {"error": {"code": self.code, "message": self.message}}


def invalid(message: str) -> Refusal:
    return Refusal(422, "validation_failed", message)


def not_found(message: str) -> Refusal:
    return Refusal(404, "not_found", message)


def canonical(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


inside = versions.inside


def parse_ranges(text: str, ecosystem: str) -> list:
    """Stored ranges as (introduced, fixed) keys in the advisory's ecosystem."""
    return [(None if r["introduced"] is None else versions.key(ecosystem, r["introduced"]),
             None if r["fixed"] is None else versions.key(ecosystem, r["fixed"]))
            for r in json.loads(text)]


days_to_fix = timeline.days_to_fix


def opt_int(text):
    return None if text is None else int(text)


def highest_day(conn) -> int:
    return int(conn.execute("SELECT value FROM meta WHERE name = 'day'").fetchone()[0])


def header(headers, name: str):
    if headers is None:
        return None
    try:
        value = headers.get(name)
    except AttributeError:
        value = None
    if value is not None:
        return value
    lowered = name.lower()
    try:
        for key, val in headers.items():
            if isinstance(key, str) and key.lower() == lowered:
                return val
    except AttributeError:
        pass
    return None


# --- body validation -----------------------------------------------------------------------

def _reject_constant(name):
    raise ValueError(name)


def parse_body(raw: bytes):
    """The request body as a JSON object, or 422."""
    try:
        text = (raw or b"").decode("utf-8")
        body = json.loads(text, parse_constant=_reject_constant)
        # JSON escapes can spell a lone surrogate, which no UTF-8 text (or SQLite) holds.
        json.dumps(body, ensure_ascii=False).encode("utf-8")
    except (UnicodeError, ValueError, RecursionError) as error:
        raise invalid(f"the body is not JSON text: {error}") from None
    if not isinstance(body, dict):
        raise invalid("the body must be a JSON object")
    return body


def fields(obj, what: str, required: tuple, optional: tuple = ()) -> dict:
    if not isinstance(obj, dict):
        raise invalid(f"{what} must be an object")
    unknown = set(obj) - set(required) - set(optional)
    if unknown:
        raise invalid(f"{what} has fields not named for it: {sorted(unknown)}")
    missing = [name for name in required if name not in obj]
    if missing:
        raise invalid(f"{what} is missing {missing}")
    return obj


def an_int(value, what: str, low=None, high=None) -> int:
    if type(value) is not int:  # pylint: disable=unidiomatic-typecheck  # bool is not an int
        raise invalid(f"{what} must be an integer")
    if (low is not None and value < low) or (high is not None and value > high):
        raise invalid(f"{what} is out of range")
    return value


def a_day(body: dict) -> int:
    return an_int(body["day"], "day", 0)


def a_version(value, ecosystem: str, what: str = "version") -> tuple:
    """The key of a version of `ecosystem` (stage 2, Versions), or 422."""
    try:
        return versions.key(ecosystem, value)
    except (ValueError, TypeError):
        raise invalid(f"{what} is not a {ecosystem} version") from None


def an_ecosystem(obj: dict) -> str:
    """The ecosystem an object names, `plain` when it names none, or 422."""
    ecosystem = obj.get("ecosystem", "plain")
    if not isinstance(ecosystem, str) or ecosystem not in ECOSYSTEMS:
        raise invalid("ecosystem must be one of " + ", ".join(ECOSYSTEMS))
    return ecosystem


def a_package(value) -> str:
    if not isinstance(value, str) or not PACKAGE.fullmatch(value):
        raise invalid("package is not a package name")
    return value


def an_id(value, what: str) -> str:
    if not isinstance(value, str) or not IDENT.fullmatch(value):
        raise invalid(f"{what} is not an id")
    return value


def a_token(value, what: str = "token") -> str:
    if not isinstance(value, str) or not value:
        raise invalid(f"{what} must be a non-empty string")
    return value


def a_criticality(value) -> int:
    return an_int(value, "criticality", 1, 5)


def some_windows(value) -> list:
    if not isinstance(value, list) or not value:
        raise invalid("windows must be a non-empty list")
    for day in value:
        an_int(day, "a window", 0, 6)
    if len(set(value)) != len(value):
        raise invalid("windows must be distinct")
    return list(value)


# --- callers ------------------------------------------------------------------------------

def authenticate(conn, headers) -> str:
    """The caller a bearer token acts for: 'feed', 'scanner', 'ops' or 'team:<id>'."""
    given = header(headers, "Authorization")
    if not isinstance(given, str):
        raise Refusal(401, "unauthenticated", "no bearer token")
    scheme, _, token = given.strip().partition(" ")
    token = token.strip()
    if scheme.lower() != "bearer" or not token:
        raise Refusal(401, "unauthenticated", "no bearer token")
    row = conn.execute("SELECT caller FROM tokens WHERE token = ? AND active = 1",
                       (token,)).fetchone()
    if row is None:
        raise Refusal(401, "unauthenticated", "unknown token")
    return row[0]


def permit(caller: str, *roles: str) -> None:
    role = "team" if caller.startswith("team:") else caller
    if role not in roles:
        raise Refusal(403, "forbidden", "this caller may not make this call")


# --- records ------------------------------------------------------------------------------

def deployment_record(conn, deployment_id: str) -> dict:
    row = conn.execute("SELECT team_id, criticality, windows, last_scan_day FROM deployments "
                       "WHERE deployment_id = ?", (deployment_id,)).fetchone()
    packages = conn.execute("SELECT ecosystem, package, version FROM running "
                            "WHERE deployment_id = ? ORDER BY ecosystem, package",
                            (deployment_id,)).fetchall()
    return {"deployment_id": deployment_id, "team_id": row[0], "criticality": row[1],
            "windows": json.loads(row[2]),
            "packages": [{"ecosystem": e, "package": p, "version": v} for e, p, v in packages],
            "last_scan_day": opt_int(row[3])}


def advisory_record(conn, advisory_id: str) -> dict:
    row = conn.execute("SELECT ecosystem, package, ranges, severity, likelihood, "
                       "published_day, exploited_day, amended_day, withdrawn_day "
                       "FROM advisories WHERE advisory_id = ?", (advisory_id,)).fetchone()
    return {"advisory_id": advisory_id, "ecosystem": row[0], "package": row[1],
            "ranges": json.loads(row[2]), "severity": row[3], "likelihood": row[4],
            "published_day": int(row[5]), "exploited_day": opt_int(row[6]),
            "amended_day": opt_int(row[7]), "withdrawn_day": opt_int(row[8])}


def known_deployment(conn, deployment_id: str, caller: str | None = None) -> None:
    """404 unless the deployment exists and, for a team, is its own."""
    row = conn.execute("SELECT team_id FROM deployments WHERE deployment_id = ?",
                       (deployment_id,)).fetchone()
    if row is None or (caller is not None and caller.startswith("team:")
                       and row[0] != caller[5:]):
        raise not_found(f"no deployment {deployment_id}")


def release_of(conn, ecosystem: str, package: str, at: tuple):
    """The release that is the same version as key `at`: (text as released, identity)."""
    identity = json.dumps(at, separators=(",", ":"))
    row = conn.execute("SELECT version FROM releases WHERE ecosystem = ? AND package = ? AND "
                       "identity = ?", (ecosystem, package, identity)).fetchone()
    return (row[0], identity) if row else (None, identity)


# --- exposures ----------------------------------------------------------------------------

def open_exposure(conn, deployment_id, advisory_id, ecosystem, package, version, day,  # pylint: disable=too-many-arguments,too-many-positional-arguments
                  severity) -> None:
    conn.execute("INSERT INTO exposures (deployment_id, advisory_id, ecosystem, package, "
                 "version, opened_day, fix_by) VALUES (?, ?, ?, ?, ?, ?, ?)",
                 (deployment_id, advisory_id, ecosystem, package, version, str(day),
                  str(day + days_to_fix(severity))))


def close_exposure(conn, deployment_id, advisory_id, row, day) -> None:
    """Close an open exposure at `day`. `row`: (any, ecosystem, package, version, opened_day,
    fix_by). One that opened the same day is not kept: no end-of-day read shows it."""
    if int(row[4]) < day:
        conn.execute("INSERT INTO closed_exposures (deployment_id, advisory_id, ecosystem, "
                     "package, version, opened_day, fix_by, closed_day) "
                     "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                     (deployment_id, advisory_id, *row[1:], str(day)))
    conn.execute("DELETE FROM exposures WHERE deployment_id = ? AND advisory_id = ?",
                 (deployment_id, advisory_id))


def rescan_exposures(conn, deployment_id: str, day: int) -> None:
    """Rule 2 after a scan: close what no longer holds, open what newly holds, and keep the
    running version, as the scan wrote it, on what still holds."""
    holding = {}
    for ecosystem, package, version in conn.execute(
            "SELECT ecosystem, package, version FROM running WHERE deployment_id = ?",
            (deployment_id,)).fetchall():
        at = versions.key(ecosystem, version)
        for advisory_id, ranges, severity in conn.execute(
                "SELECT advisory_id, ranges, severity FROM advisories "
                "WHERE ecosystem = ? AND package = ? AND withdrawn_day IS NULL",
                (ecosystem, package)):
            if inside(at, parse_ranges(ranges, ecosystem)):
                holding[advisory_id] = (ecosystem, package, version, severity)
    held = {row[0]: row for row in conn.execute(
        "SELECT advisory_id, ecosystem, package, version, opened_day, fix_by FROM exposures "
        "WHERE deployment_id = ?", (deployment_id,))}
    for advisory_id, row in held.items():
        if advisory_id not in holding:
            close_exposure(conn, deployment_id, advisory_id, row, day)
    for advisory_id, (ecosystem, package, version, severity) in holding.items():
        if advisory_id in held:
            if held[advisory_id][3] != version:
                conn.execute("UPDATE exposures SET version = ? WHERE deployment_id = ? AND "
                             "advisory_id = ?", (version, deployment_id, advisory_id))
        else:
            open_exposure(conn, deployment_id, advisory_id, ecosystem, package, version, day,
                          severity)


def exposure_rows(conn, where: str = "", params: tuple = (), tail: str = "") -> list:
    return conn.execute(
        "SELECT e.deployment_id, e.advisory_id, e.ecosystem, e.package, e.version, "
        "e.opened_day, e.fix_by, a.severity, a.exploited_day FROM exposures e "
        "JOIN advisories a ON a.advisory_id = e.advisory_id "
        "JOIN deployments d ON d.deployment_id = e.deployment_id " + where +
        " ORDER BY e.deployment_id, e.advisory_id " + tail, params).fetchall()


def exposure_record(row, today: int, via: list, until) -> dict:
    fix_by = int(row[6])
    return {"deployment_id": row[0], "advisory_id": row[1], "ecosystem": row[2],
            "package": row[3], "version": row[4], "via": via, "opened_day": int(row[5]),
            "fix_by": fix_by, "exploited": row[8] is not None,
            "overdue": today > fix_by and until is None, "accepted_until": until}


def running_via(conn, deployment_ids, requires=None) -> dict:
    """{deployment_id: {(ecosystem, package): via}} for what each deployment runs now."""
    requires = requires or dependencies.Requires(conn)
    found = {}
    for deployment_id in deployment_ids:
        found[deployment_id] = dependencies.via(conn, conn.execute(
            "SELECT ecosystem, package, version FROM running WHERE deployment_id = ?",
            (deployment_id,)).fetchall(), requires)
    return found


def frozen_on(spans: list, day: int) -> bool:
    return any(start <= day <= until for start, until in spans)


# --- plans --------------------------------------------------------------------------------

def _per_mille(curve) -> tuple:
    return tuple(round(1000 * value) for value in curve)


# Fixed integer tables, so a plan is the same on every platform: the share of an unflagged
# advisory's eventual exploitation still to come after `s` days, and the share of it that
# arrives within `k` days, both per mille, on a ten-day scale.
STILL = _per_mille(math.exp(-s / 10) for s in range(200))
GROWN = _per_mille(1 - math.exp(-k / 10) for k in range(64))


class Coverage:  # pylint: disable=too-many-instance-attributes
    """One package's released versions, oldest first, each with the set of the package's
    advisories whose ranges contain it, as a bitmask over `advisories`, and what the release
    requires, as [((ecosystem, package), introduced key, fixed key)]. Built in one sweep over
    the ranges: O(releases + ranges), never releases x advisories. Yanked releases keep their
    place (a deployment may run one) but are never a target."""

    def __init__(self, releases: list, advisories: list):
        self.keys = [at for at, _, _, _ in releases]
        self.texts = [text for _, text, _, _ in releases]
        self.requires = [needs for _, _, _, needs in releases]
        self.position = {at: i for i, at in enumerate(self.keys)}
        self.usable = [i for i, (_, _, yanked, _) in enumerate(releases) if not yanked]
        self.advisories = [a for a, _ in advisories]
        self.bit = {a: 1 << i for i, a in enumerate(self.advisories)}
        keys = self.keys
        count = len(keys)
        toggles = [0] * (count + 1)
        for i, (_, ranges) in enumerate(advisories):
            spans = sorted((0 if low is None else bisect_left(keys, low),
                            count if high is None else bisect_left(keys, high))
                           for low, high in ranges)
            merged = []
            for start, stop in spans:
                if start >= stop:
                    continue
                if merged and start <= merged[-1][1]:
                    merged[-1][1] = max(merged[-1][1], stop)
                else:
                    merged.append([start, stop])
            for start, stop in merged:
                toggles[start] ^= 1 << i
                toggles[stop] ^= 1 << i
        self.masks, current = [], 0
        for i in range(count):
            current ^= toggles[i]
            self.masks.append(current)
        everything = (1 << len(self.advisories)) - 1
        usable = set(self.usable)
        self.always = [everything] * (count + 1)      # AND of the usable masks from i on
        for i in range(count - 1, -1, -1):
            self.always[i] = self.always[i + 1] & (self.masks[i] if i in usable else everything)
        self.clean = [i for i in self.usable if self.masks[i] == 0]
        self._targets: dict[tuple, tuple] = {}

    def bits(self, mask: int):
        while mask:
            low = mask & -mask
            yield self.advisories[low.bit_length() - 1]
            mask ^= low

    def newer(self, running: int) -> list:
        """The usable releases newer than release `running`, oldest first."""
        return self.usable[bisect_left(self.usable, running + 1):]

    def closable(self, running: int, held: int) -> bool:
        """Whether some usable newer release lies outside one of the `held` advisories."""
        return bool(held & ~self.always[running + 1])

    def newest_clean(self, running: int):
        return self.clean[-1] if self.clean and self.clean[-1] > running else None

    def targets(self, running: int, held: int) -> tuple:
        """A bounded set of usable newer releases worth weighing for a deployment that runs
        release `running` and is exposed to `held`: the next one, the oldest and newest that
        no advisory covers, the newest, the first that closes something, the oldest that
        closes everything held and, among the next `SCAN`, the one leaving least held."""
        key = (running, held)
        if key not in self._targets:
            start = bisect_left(self.usable, running + 1)
            if start == len(self.usable):
                self._targets[key] = ()
                return ()
            found = {self.usable[start], self.usable[-1]}
            later = bisect_left(self.clean, running + 1)
            if later < len(self.clean):
                found.add(self.clean[later])
                found.add(self.clean[-1])
            first = best = None
            for n, i in enumerate(self.usable[start:]):
                left = self.masks[i] & held
                if first is None and left != held:
                    first = i                          # the first that closes anything
                    found.add(i)
                if not left:
                    found.add(i)                       # the oldest that closes everything
                    break
                if n < Planner.SCAN:
                    rank = (bin(left).count("1"), bin(self.masks[i] & ~held).count("1"))
                    if best is None or rank < best[0]:
                        best = (rank, i)
                elif first is not None:
                    break
            if best is not None:
                found.add(best[1])
            self._targets[key] = tuple(sorted(found))
        return self._targets[key]


class Planner:  # pylint: disable=too-few-public-methods,too-many-instance-attributes
    """Chooses a day's upgrades.

    Rules 3 and 4 are the contract, with slots counted as stage 2 counts them and
    requirements as stage 3 adds them: only windowed deployments not frozen that day, only
    packages they run, only to a newer released version that is not yanked, one upgrade per
    deployment and package; once a deployment's upgrades are carried out together, every
    requirement of an upgraded package holds and so does every requirement on one; upgrades
    of one non-plain package to one version share a slot; and every slot is used while some
    set of upgrades of one deployment that rule 3 lets join the plan would still close an
    open exposure.

    Each (deployment, package, target) is valued by the expected weight the upgrade removes
    if it waited instead (until the deployment's next unfrozen window plus a week of
    competition for slots), minus what the target would newly expose over the same span.
    Targets come from a bounded set of newer releases (`Coverage.targets`). An upgrade that
    would leave a requirement broken becomes a bundle: the fewest further upgrades of the
    same deployment that mend it, found as rule 4's search finds them (move the required
    package into the range, or the requiring one to a newer release). Slots go, best value
    per slot first, to bundles grouped by the non-plain (package, version) pairs they share
    across deployments; then to moving packages to their newest release no known advisory
    covers; then to every remaining set rule 4 requires, found by an exhaustive search;
    and deployments join an already-paid shared slot for free wherever that helps.
    All values are integers.

    Cost is bounded at the spec's largest volume: one pass over the open exposures, one
    sweep per package to build its coverage, a fixed number of targets per (deployment,
    package), bundle searches with a fixed node budget and a lazy greedy over the groups.
    """

    BACKLOG = 7               # days a deferred upgrade may wait beyond the next window
    SCAN = 48                 # newer releases searched for the one leaving the least held
    HORIZON = 35              # days searched for a deployment's next unfrozen window
    DEPTH = 3                 # most further upgrades a valued bundle may carry
    NODES = 120               # search states per valued bundle
    FURTHER = 24              # more newer releases tried when no bounded target mends
    PAIR_NODES = 4000         # search states per optional free join once slots are spent
    BUDGET = 30000            # search states for valuing bundles, per plan

    def __init__(self, conn, day: int, slots: int):
        self.conn, self.day, self.slots = conn, day, slots
        self.advisories: dict[str, tuple] = {}
        self.coverage: dict[tuple, Coverage] = {}
        self._unit: dict[tuple, int] = {}
        self._values: dict[tuple, int] = {}
        self._failed: dict[tuple, tuple] = {}
        self.used = 0
        self.searched = 0                            # states of rule 4's exhaustive searches
        self.budget = self.BUDGET
        self.chosen: dict[tuple, int] = {}          # (deployment, package) -> target index
        self.moves: dict[str, dict] = {}            # deployment -> {package: target index}
        self.opened: set = set()                    # (package, target index) paid for
        self.windowed: dict = {}
        self.run: dict[str, dict] = {}              # deployment -> {package: running index}
        self.rev: dict[str, dict] = {}              # deployment -> {package: [requirers]}
        self.exposed: dict[tuple, dict] = {}
        self.best: dict[tuple, int] = {}

    # ---- what the fleet looks like today ---------------------------------------------------

    def _windowed(self) -> dict:
        frozen: dict[str, list] = {}
        for deployment_id, start, until in self.conn.execute(
                "SELECT deployment_id, start, until FROM freezes"):
            frozen.setdefault(deployment_id, []).append((int(start), int(until)))
        windowed = {}
        for deployment_id, criticality, windows in self.conn.execute(
                "SELECT deployment_id, criticality, windows FROM deployments"):
            days, spans = json.loads(windows), frozen.get(deployment_id, [])
            if self.day % 7 not in days or frozen_on(spans, self.day):
                continue
            gap = next((k for k in range(1, self.HORIZON)
                        if (self.day + k) % 7 in days and not frozen_on(spans, self.day + k)),
                       self.HORIZON)
            windowed[deployment_id] = (criticality, gap)
        return windowed

    def plan(self) -> list:
        if self.slots <= 0:
            return []
        self.windowed = self._windowed()
        if not self.windowed:
            return []
        running: dict[str, dict] = {}
        for deployment_id, ecosystem, package, version in self.conn.execute(
                "SELECT deployment_id, ecosystem, package, version FROM running"):
            if deployment_id in self.windowed:
                running.setdefault(deployment_id, {})[(ecosystem, package)] = version
        accepted = history.accepted_on(self.conn, self.day)    # stage 4: weigh nothing today
        for deployment_id, advisory_id, ecosystem, package, fix_by in self.conn.execute(
                "SELECT deployment_id, advisory_id, ecosystem, package, fix_by FROM exposures"):
            if deployment_id in self.windowed and (deployment_id, advisory_id) not in accepted:
                self.exposed.setdefault((deployment_id, (ecosystem, package)), {})[
                    advisory_id] = int(fix_by)
        self._load({p for packages in running.values() for p in packages})
        for deployment_id, packages in running.items():
            at = {p: self.coverage[p].position[versions.key(p[0], v)]
                  for p, v in packages.items()}
            needed: dict[tuple, list] = {}
            for package, i in at.items():
                for dep, low, high in self.coverage[package].requires[i]:
                    if dep in at:
                        needed.setdefault(dep, []).append((package, low, high))
            self.run[deployment_id], self.rev[deployment_id] = at, needed

        options: dict[tuple, dict] = {}     # (deployment, package) -> {target: value}
        for (deployment_id, package), _held in self.exposed.items():
            cover, at, mask = self._where(deployment_id, package)
            if not cover.closable(at, mask):
                continue                     # no usable release would close any of them
            options[(deployment_id, package)] = {
                t: self._val(deployment_id, package, t) for t in cover.targets(at, mask)}
        self._greedy(self._bundles(options))
        self._greedy(self._bundles(self._proactive(), alone=True))
        self.best = {pair: max(found.values()) for pair, found in options.items()}
        while True:
            filled = self._fill()
            joined = self._join()
            if not filled and not joined:
                break
        return [{"deployment_id": d, "ecosystem": p[0], "package": p[1],
                 "version": self.coverage[p].texts[t]}
                for (d, p), t in sorted(self.chosen.items())]

    # ---- requirements ----------------------------------------------------------------------

    def _broken(self, deployment_id: str, extra: dict):
        """The first requirement left broken once the deployment's planned upgrades and
        `extra` ({package: target}) are carried out together, of or on a moved package:
        (holder, required package, introduced key, fixed key), or None."""
        run, needed, coverage = self.run[deployment_id], self.rev[deployment_id], self.coverage
        taken = self.moves.get(deployment_id)
        moves = {**taken, **extra} if taken else extra
        for package, target in moves.items():
            for dep, low, high in coverage[package].requires[target]:
                at = moves.get(dep)
                if at is None:
                    at = run.get(dep)
                if at is None or not dependencies.within(coverage[dep].keys[at], low, high):
                    return package, dep, low, high
            key = coverage[package].keys[target]
            for holder, low, high in needed.get(package, ()):
                if holder not in moves and not dependencies.within(key, low, high):
                    return holder, package, low, high
        return None

    def _search(self, deployment_id: str, starts: list, nodes: int, *,  # pylint: disable=too-many-locals
                room=None, size=None):
        """Rule 4's search: a set of upgrades of the deployment, holding one of `starts`
        ({package: target}), that rule 3 lets join the plan within `room` more slots and
        at most `size` upgrades; None when there is none or `nodes` states run out. A broken
        requirement is mended by moving the required package into its range or the
        requiring one to any newer release, each package at most once; every solution's
        packages are among those choices, and a set's slots only grow as it does."""
        run, taken = self.run[deployment_id], self.moves.get(deployment_id, {})
        for start in starts:                     # a lone upgrade first, wherever one fits
            if (room is None or self._price(deployment_id, start) <= room) and \
                    self._broken(deployment_id, start) is None:
                return start
        seen: set = set()
        for start in starts:
            stack = [start]
            while stack:
                chosen = stack.pop()
                state = frozenset(chosen.items())
                if state in seen:
                    continue
                seen.add(state)
                if nodes is not None:            # a bounded search, for valuing only
                    if len(seen) > nodes or self.budget <= 0:
                        return None
                    self.budget -= 1
                else:
                    self.searched += 1
                if room is not None and self._price(deployment_id, chosen) > room:
                    continue
                problem = self._broken(deployment_id, chosen)
                if problem is None:
                    return chosen
                if size is not None and len(chosen) >= size:
                    continue
                holder, dep, low, high = problem
                options = []
                if dep in run and dep not in chosen and dep not in taken:
                    cover = self.coverage[dep]
                    options += [(dep, v) for v in cover.newer(run[dep])
                                if dependencies.within(cover.keys[v], low, high)]
                if holder in run and holder not in chosen and holder not in taken:
                    options += [(holder, v) for v in self.coverage[holder].newer(run[holder])]
                stack.extend({**chosen, package: v} for package, v in reversed(options))
        return None

    def _smallest(self, deployment_id: str, package: tuple, target: int):
        """The fewest upgrades, moving `package` to `target`, that rule 3 lets join."""
        start = {package: target}
        if self._broken(deployment_id, start) is None:
            return start
        for size in range(2, self.DEPTH + 2):
            found = self._search(deployment_id, [start], self.NODES, size=size)
            if found:
                return found
        return None

    # ---- choosing --------------------------------------------------------------------------

    def _price(self, deployment_id: str, extra: dict) -> int:
        """The further slots `extra` takes on the deployment, given what is already paid."""
        taken = self.moves.get(deployment_id, {})
        plain, shared = 0, set()
        for package, target in extra.items():
            if taken.get(package) == target:
                continue
            if package[0] == "plain":
                plain += 1
            elif (package, target) not in self.opened:
                shared.add((package, target))
        return plain + len(shared)

    def _take(self, deployment_id: str, bundle: dict) -> None:
        taken = self.moves.setdefault(deployment_id, {})
        for package, target in sorted(bundle.items()):
            if package in taken:
                continue
            taken[package] = target
            self.chosen[(deployment_id, package)] = target
            if package[0] == "plain":
                self.used += 1
            elif (package, target) not in self.opened:
                self.opened.add((package, target))
                self.used += 1

    def _bundles(self, options: dict, alone: bool = False) -> dict:
        """Group each worthwhile (deployment, package, target) of `options`, mended into a
        bundle, by the non-plain (package, target) pairs it would pay for (plain upgrades
        each pay their own slot, so they keep their deployment in the group's key)."""
        groups: dict[tuple, dict] = {}
        for (deployment_id, package), targets in sorted(options.items()):
            if (deployment_id, package) in self.chosen:
                continue
            found = False
            for target in sorted(targets, key=lambda t: (-targets[t], t)):
                if targets[target] <= 0:
                    continue
                found |= self._group(groups, deployment_id, package, target, alone)
            if found or alone:
                continue
            cover, at, mask = self._where(deployment_id, package)
            tried = 0
            for target in cover.newer(at):
                if target in targets or cover.masks[target] & mask == mask:
                    continue
                tried += 1
                if tried > self.FURTHER or self._group(groups, deployment_id, package, target,
                                                       alone):
                    break
        return groups

    def _group(self, groups, deployment_id, package, target, alone) -> bool:  # pylint: disable=too-many-arguments,too-many-positional-arguments
        start = {package: target}
        if alone:
            bundle = start if self._broken(deployment_id, start) is None else None
        else:
            bundle = self._smallest(deployment_id, package, target)
        if bundle is None:
            return False
        value = sum(self._val(deployment_id, p, t) for p, t in bundle.items())
        if value <= 0:
            return False
        key = tuple(sorted((p, t) for p, t in bundle.items() if p[0] != "plain"))
        if any(p[0] == "plain" for p in bundle):
            key += (deployment_id,)
        groups.setdefault(key, {})[deployment_id] = bundle
        return True

    def _worth(self, members: dict):
        """(value per slot, the members still worth moving with what they add, slots), or
        None: a member whose bundle now conflicts with its deployment's plan drops out."""
        live, value, shared, plain = {}, 0, set(), 0
        for deployment_id, bundle in members.items():
            taken = self.moves.get(deployment_id, {})
            if any(taken.get(p, t) != t for p, t in bundle.items()):
                continue
            extra = {p: t for p, t in bundle.items() if p not in taken}
            if not extra or self._broken(deployment_id, extra) is not None:
                continue
            gain = sum(self._val(deployment_id, p, t) for p, t in extra.items())
            if gain <= 0:
                continue
            live[deployment_id] = extra
            value += gain
            for p, t in extra.items():
                if p[0] == "plain":
                    plain += 1
                elif (p, t) not in self.opened:
                    shared.add((p, t))
        if not live:
            return None
        price = plain + len(shared)
        return (value * 1024 // price if price else value << 40), live, price

    def _greedy(self, groups: dict) -> None:
        """Spend slots best value per slot first. Lazy: a group's worth is rechecked when it
        comes up, since its deployments may have been planned meanwhile."""
        order = sorted(groups, key=repr)
        heap = []
        for n, group in enumerate(order):
            worth = self._worth(groups[group])
            if worth is not None:
                heap.append((-worth[0], n))
        heapq.heapify(heap)
        while heap and self.used < self.slots:
            rank, n = heapq.heappop(heap)
            worth = self._worth(groups[order[n]])
            if worth is None:
                continue
            now, live, price = worth
            if now < -rank:
                heapq.heappush(heap, (-now, n))
                continue
            if self.used + price > self.slots:
                continue
            for deployment_id, extra in sorted(live.items()):
                self._take(deployment_id, extra)

    def _proactive(self) -> dict:
        """Upgrades of packages no open exposure needs today to their newest release that no
        known advisory covers, valued by criticality and how often the package is advised."""
        found = {}
        for deployment_id, packages in sorted(self.run.items()):
            criticality, _gap = self.windowed[deployment_id]
            for package in packages:
                if (deployment_id, package) in self.chosen:
                    continue
                cover, at, _mask = self._where(deployment_id, package)
                target = cover.newest_clean(at)
                if target is not None:
                    found[(deployment_id, package)] = {
                        target: criticality * (1 + len(cover.advisories))}
        return found

    def _fill(self) -> bool:
        """Rule 4: while slots remain, each exposed (deployment, package) that some set of
        upgrades rule 3 allows would still help gets one; once every slot is used, only a
        set that costs nothing and gains something joins."""
        added = False
        for pair in sorted(self.exposed, key=lambda k: (-self.best.get(k, 0), k)):
            if pair in self.chosen:
                continue
            deployment_id, package = pair
            cover, at, mask = self._where(deployment_id, package)
            if not cover.closable(at, mask):
                continue
            room = self.slots - self.used
            stamp = (len(self.moves.get(deployment_id, ())), len(self.opened))
            failed = self._failed.get(pair)
            if failed is not None and failed[0] == stamp and failed[1] >= room:
                continue
            useful = sorted((t for t in cover.newer(at) if cover.masks[t] & mask != mask),
                            key=lambda t: (-self._val(deployment_id, package, t), t))
            # While slots remain rule 4 needs a certain answer, so that search is exhaustive;
            # once they are spent a set must cost nothing, and a bounded search will do.
            found = self._search(deployment_id, [{package: t} for t in useful],
                                 None if room > 0 else self.PAIR_NODES, room=room)
            if found is None:
                self._failed[pair] = (stamp, room)
                continue
            if room <= 0 and sum(self._val(deployment_id, p, t) for p, t in found.items()) <= 0:
                self._failed[pair] = (stamp, room)
                continue
            self._take(deployment_id, found)
            added = True
        return added

    def _join(self) -> bool:
        """Deployments that gain from a shared slot already paid for take it, at no cost."""
        added = False
        for package, target in sorted(self.opened):
            cover = self.coverage[package]
            for deployment_id, packages in sorted(self.run.items()):
                if package not in packages or (deployment_id, package) in self.chosen or \
                        target <= packages[package]:
                    continue
                value = self._val(deployment_id, package, target)
                if (value > 0 or (value == 0 and cover.masks[target] == 0)) and \
                        self._broken(deployment_id, {package: target}) is None:
                    self._take(deployment_id, {package: target})
                    added = True
        return added

    # ---- values ----------------------------------------------------------------------------

    def _where(self, deployment_id: str, package: tuple):
        cover = self.coverage[package]
        at = self.run[deployment_id][package]
        mask = 0
        for advisory_id in self.exposed.get((deployment_id, package), ()):
            mask |= cover.bit[advisory_id]
        return cover, at, mask

    def _val(self, deployment_id: str, package: tuple, target: int) -> int:
        key = (deployment_id, package, target)
        if key not in self._values:
            self._values[key] = self._value(deployment_id, package, target)
        return self._values[key]

    def _value(self, deployment_id: str, package: tuple, target: int) -> int:
        cover, _at, mask = self._where(deployment_id, package)
        held = self.exposed.get((deployment_id, package), {})
        criticality, gap = self.windowed[deployment_id]
        value = 0
        for advisory_id in cover.bits(mask & ~cover.masks[target]):
            value += self._cost(advisory_id, gap, held[advisory_id])
        for advisory_id in cover.bits(cover.masks[target] & ~mask):
            value -= self._cost(advisory_id, gap, self.day + days_to_fix(
                self.advisories[advisory_id][0]))
        return value * criticality

    def _load(self, packages: set) -> None:
        by_package: dict[tuple, list] = {p: [] for p in packages}
        for advisory_id, ecosystem, package, ranges, severity, likelihood, published, \
                exploited in self.conn.execute(
                    "SELECT advisory_id, ecosystem, package, ranges, severity, likelihood, "
                    "published_day, exploited_day FROM advisories "
                    "WHERE withdrawn_day IS NULL ORDER BY advisory_id"):
            if (ecosystem, package) in by_package:
                self.advisories[advisory_id] = (severity, likelihood, int(published),
                                                opt_int(exploited))
                by_package[(ecosystem, package)].append(
                    (advisory_id, parse_ranges(ranges, ecosystem)))
        yanked = set(self.conn.execute("SELECT ecosystem, package, identity FROM yanks"))
        releases: dict[tuple, list] = {p: [] for p in packages}
        for ecosystem, package, text, identity, requires in self.conn.execute(
                "SELECT ecosystem, package, version, identity, requires FROM releases"):
            if (ecosystem, package) in releases:
                needs = [((ecosystem, name), low, high) for name, low, high
                         in dependencies.parse(requires, ecosystem)] if requires != "[]" else []
                releases[(ecosystem, package)].append(
                    (versions.key(ecosystem, text), text,
                     (ecosystem, package, identity) in yanked, needs))
        for package in packages:
            self.coverage[package] = Coverage(sorted(releases[package], key=lambda r: r[0]),
                                              by_package[package])

    def _cost(self, advisory_id: str, gap: int, fix_by: int) -> int:
        """Expected weight per unit of criticality, in thousandths, that an exposure adds if
        its upgrade waits: through the deployment's next window and a week of competing for
        slots. Exact integers; cached per advisory, gap and fix-by day relative to today."""
        span = gap + self.BACKLOG
        due = min(max(fix_by - self.day, -1), span)
        key = (advisory_id, gap, due)
        if key not in self._unit:
            severity, likelihood, published, exploited = self.advisories[advisory_id]
            if exploited is not None:
                chance = 1000
            else:
                since = self.day - published
                still = STILL[since] if 0 <= since < len(STILL) else 0
                rest = (1000 - likelihood) * 1000 + likelihood * still
                chance = likelihood * still * 1000 // rest if rest else 1000
            total = 0
            for ahead in range(span):
                factor = EXPLOITED * 1000 if exploited is not None else \
                    1000 + (EXPLOITED - 1) * chance * GROWN[min(ahead, len(GROWN) - 1)] // 1000
                total += severity * factor * (OVERDUE if ahead > due else 1)
            self._unit[key] = total
        return self._unit[key]


# --- the endpoints ------------------------------------------------------------------------

def do_reset(conn, body: dict) -> None:
    fields(body, "the reset", ("teams", "deployments", "feed_token", "scanner_token",
                               "ops_token"))
    teams, deployments = body["teams"], body["deployments"]
    if not isinstance(teams, list) or not isinstance(deployments, list):
        raise invalid("teams and deployments must be lists")
    tokens, team_ids, deployment_ids = [], [], []
    for team in teams:
        fields(team, "a team", ("team_id", "token"))
        team_ids.append(an_id(team["team_id"], "team_id"))
        tokens.append((a_token(team["token"]), "team:" + team["team_id"]))
    for role in ("feed", "scanner", "ops"):
        tokens.append((a_token(body[f"{role}_token"], f"{role}_token"), role))
    rows = []
    for deployment in deployments:
        fields(deployment, "a deployment", ("deployment_id", "team_id", "criticality",
                                            "windows"))
        deployment_ids.append(an_id(deployment["deployment_id"], "deployment_id"))
        an_id(deployment["team_id"], "team_id")
        if deployment["team_id"] not in team_ids:
            raise invalid(f"deployment {deployment['deployment_id']} names an unlisted team")
        criticality = a_criticality(deployment["criticality"])
        windows = json.dumps(some_windows(deployment["windows"]))
        rows.append((deployment["deployment_id"], deployment["team_id"], criticality, windows,
                     criticality, windows))
    if len(set(team_ids)) != len(team_ids) or len(set(deployment_ids)) != len(deployment_ids):
        raise invalid("ids must be unique")
    if len({t for t, _ in tokens}) != len(tokens):
        raise invalid("tokens must be unique")
    wipe(conn)
    conn.executemany("INSERT INTO teams (team_id) VALUES (?)", [(t,) for t in team_ids])
    conn.executemany("INSERT INTO tokens (token, caller, active) VALUES (?, ?, 1)", tokens)
    conn.executemany("INSERT INTO deployments (deployment_id, team_id, criticality, windows, "
                     "last_scan_day, first_criticality, first_windows) "
                     "VALUES (?, ?, ?, ?, NULL, ?, ?)", rows)
    conn.execute("INSERT INTO meta (name, value) VALUES ('day', '0')")


def wipe(conn) -> None:
    for table in TABLES:
        conn.execute(f"DELETE FROM {table}")


# What each exported column may hold: t text, d a day (decimal text), j JSON text,
# i integer; "?" allows null.
KINDS = {
    "meta": "tt", "tokens": "tti", "teams": "t",
    "deployments": ("t", "t", "i", "j", "d?", "i", "j"),
    "running": "tttt", "scans": ("i", "t", "d", "j", "d"),
    "changes": ("i", "t", "d", "i?", "j?"),
    "grants": ("i", "t", "t", "d"), "releases": ("t", "t", "t", "j", "d", "j"),
    "yanks": ("t", "t", "j", "d"), "freezes": ("i", "t", "d", "d", "d"),
    "advisories": ("t", "t", "t", "j", "i", "i", "d", "d?", "d?", "d?", "d?", "j", "i"),
    "amendments": ("i", "t", "d", "j", "i"), "acceptances": ("i", "t", "t", "d", "d"),
    "exposures": ("t", "t", "t", "t", "t", "d", "d"),
    "closed_exposures": ("i", "t", "t", "t", "t", "t", "d", "d", "d"),
    "plans": ("d", "i", "j"), "responses": ("t", "t", "t", "j", "i", "j"),
}
_key: list = []


def export_key() -> bytes:
    """The snapshot signing key: the image's, or else this machine's local one."""
    if not _key:
        _key.append(_read_key(KEY_FILE) or _local_key())
    return _key[0]


def _read_key(path: str):
    try:
        with open(path, "rb") as handle:
            key = handle.read()
    except OSError:
        return None
    return key if len(key) >= 16 else None


def _local_key() -> bytes:
    for _ in range(50):
        key = _read_key(LOCAL_KEY_FILE)
        if key:
            return key
        draft = f"{LOCAL_KEY_FILE}.{os.getpid()}.{secrets.token_hex(4)}"
        with open(os.open(draft, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as out:
            out.write(secrets.token_bytes(32))
        try:
            os.link(draft, LOCAL_KEY_FILE)      # atomic: the first writer's key wins
        except FileExistsError:
            pass
        finally:
            os.unlink(draft)
    raise RuntimeError("no snapshot signing key")


def checksum(tables) -> str:
    return hmac.new(export_key(), canonical(tables).encode(), hashlib.sha256).hexdigest()


def do_export(conn) -> dict:
    tables = {}
    for table, columns in TABLES.items():
        order = ", ".join(columns)
        tables[table] = [list(row) for row in conn.execute(
            f"SELECT {order} FROM {table} ORDER BY {order}")]
    return {"format": EXPORT_FORMAT, "version": EXPORT_VERSION, "tables": tables,
            "checksum": checksum(tables)}


def _cell_ok(cell, kind: str) -> bool:
    if cell is None:
        return kind.endswith("?")
    kind = kind.rstrip("?")
    if kind == "i":
        return type(cell) is int and -2 ** 63 <= cell < 2 ** 63  # pylint: disable=unidiomatic-typecheck
    if not isinstance(cell, str):
        return False
    if kind == "d":
        return re.fullmatch(r"0|[1-9][0-9]*", cell) is not None
    if kind == "j":
        try:
            json.loads(cell)
        except ValueError:
            return False
    return True


def do_import(conn, raw: bytes) -> None:
    """Replace all state with an exported document, or refuse it (422) and change nothing:
    this service's own signed snapshot, or a stage-1, -2 or -3 export to take over."""
    foreign = invalid("not a document this service exported")
    document = parse_body(raw)
    if set(document) != {"format", "version", "tables", "checksum"} or \
            document["format"] != EXPORT_FORMAT or type(document["version"]) is not int:  # pylint: disable=unidiomatic-typecheck
        raise foreign
    if document["version"] == migration.STAGE_1_VERSION:
        try:
            tables = migration_stage3.upgrade(
                migration_stage2.upgrade(migration.from_stage_1(document)))
        except migration.Unfit as error:
            raise invalid(f"not a stage-1 export this service can take over: {error}") \
                from None
        _restore(conn, tables, foreign)
        return
    if document["version"] == migration_stage2.STAGE_2_VERSION:
        try:
            tables = migration_stage3.upgrade(migration_stage2.from_stage_2(document))
        except migration_stage2.Unfit as error:
            raise invalid(f"not a stage-2 export this service can take over: {error}") \
                from None
        _restore(conn, tables, foreign)
        return
    if document["version"] == migration_stage3.STAGE_3_VERSION:
        try:
            tables = migration_stage3.from_stage_3(document)
        except migration_stage3.Unfit as error:
            raise invalid(f"not a stage-3 export this service can take over: {error}") \
                from None
        _restore(conn, tables, foreign)
        return
    if document["version"] != EXPORT_VERSION or \
            not isinstance(document["checksum"], str) or \
            not re.fullmatch(r"[0-9a-f]{64}", document["checksum"], re.ASCII):
        raise foreign
    tables = document["tables"]
    if not isinstance(tables, dict) or set(tables) != set(TABLES):
        raise foreign
    for table, columns in TABLES.items():
        rows, kinds = tables[table], KINDS[table]
        if not isinstance(rows, list) or not all(
                isinstance(row, list) and len(row) == len(columns) and
                all(_cell_ok(cell, kind) for cell, kind in zip(row, kinds)) for row in rows):
            raise foreign
    if not hmac.compare_digest(document["checksum"], checksum(tables)):
        raise foreign
    names = [row[0] for row in tables["meta"]]
    if names not in (["day"], ["as_of_floor", "day"], ["day", "predecessor_floor"],
                     ["as_of_floor", "day", "predecessor_floor"]) or \
            not all(re.fullmatch(r"0|[1-9][0-9]*", row[1]) for row in tables["meta"]):
        raise foreign
    _restore(conn, tables, foreign)


def _restore(conn, tables: dict, foreign: Refusal) -> None:
    """Replace every table with `tables`, all or nothing."""
    conn.execute("SAVEPOINT import_state")
    try:
        wipe(conn)
        for table, columns in TABLES.items():
            marks = ", ".join("?" for _ in columns)
            conn.executemany(f"INSERT INTO {table} ({', '.join(columns)}) VALUES ({marks})",
                             [tuple(row) for row in tables[table]])
    except sqlite3.Error:
        conn.execute("ROLLBACK TO import_state")
        conn.execute("RELEASE import_state")
        raise foreign from None
    conn.execute("RELEASE import_state")


def check_tokens_body(body):
    fields(body, "the body", ("token", "day"), ("role", "team_id"))
    a_day(body)
    a_token(body["token"])
    if ("role" in body) == ("team_id" in body):
        raise invalid("name exactly one of role and team_id")
    if "role" in body and body["role"] not in ("feed", "scanner"):
        raise invalid("role must be feed or scanner")
    if "team_id" in body:
        an_id(body["team_id"], "team_id")


def apply_tokens(conn, body, day):
    if "team_id" in body:
        if conn.execute("SELECT 1 FROM teams WHERE team_id = ?",
                        (body["team_id"],)).fetchone() is None:
            raise not_found(f"no team {body['team_id']}")
        who, echo = "team:" + body["team_id"], {"team_id": body["team_id"]}
    else:
        who, echo = body["role"], {"role": body["role"]}
    if conn.execute("SELECT 1 FROM tokens WHERE token = ?", (body["token"],)).fetchone():
        raise Refusal(409, "token_taken", "that token is or was held")
    conn.execute("UPDATE tokens SET active = 0 WHERE caller = ?", (who,))
    conn.execute("INSERT INTO tokens (token, caller, active) VALUES (?, ?, 1)",
                 (body["token"], who))
    conn.execute("INSERT INTO grants (caller, token, day) VALUES (?, ?, ?)",
                 (who, body["token"], str(day)))
    return 200, {"token": {**echo, "day": day}}


def check_release_body(body):
    fields(body, "the body", ("package", "version", "day"), ("ecosystem", "requires"))
    a_day(body)
    package = a_package(body["package"])
    ecosystem = an_ecosystem(body)
    a_version(body["version"], ecosystem)
    if "requires" in body:
        some_requires(body["requires"], ecosystem, package)


def some_requires(value, ecosystem: str, package: str) -> list:
    """Stage 3, Requirements: up to 10 other packages of the ecosystem, each at most once,
    each with a range as in spec §3 in the ecosystem's order."""
    if not isinstance(value, list) or len(value) > 10:
        raise invalid("requires must be a list of at most 10 requirements")
    named = set()
    for one in value:
        fields(one, "a requirement", ("package", "range"))
        if a_package(one["package"]) == package:
            raise invalid("a release cannot require its own package")
        if one["package"] in named:
            raise invalid(f"{one['package']} is required twice")
        named.add(one["package"])
        a_range(one["range"], ecosystem)
    return value


def a_range(one, ecosystem: str) -> None:
    fields(one, "a range", ("introduced", "fixed"))
    low = None if one["introduced"] is None else \
        a_version(one["introduced"], ecosystem, "introduced")
    high = None if one["fixed"] is None else a_version(one["fixed"], ecosystem, "fixed")
    if low is not None and high is not None and not low < high:
        raise invalid("introduced must be older than fixed")


def apply_release(conn, body, day):
    ecosystem, package, version = an_ecosystem(body), body["package"], body["version"]
    known, identity = release_of(conn, ecosystem, package, versions.key(ecosystem, version))
    if known is not None:
        raise Refusal(409, "already_released",
                      f"{ecosystem} {package} {version} is already released as {known}")
    requires = [{"package": r["package"], "range": {"introduced": r["range"]["introduced"],
                                                    "fixed": r["range"]["fixed"]}}
                for r in body.get("requires", [])]
    conn.execute("INSERT INTO releases (ecosystem, package, version, identity, day, requires) "
                 "VALUES (?, ?, ?, ?, ?, ?)", (ecosystem, package, version, identity, str(day),
                                               canonical(requires)))
    return 201, {"release": {"ecosystem": ecosystem, "package": package, "version": version,
                             "day": day, "requires": requires}}


def check_yank_body(body):
    fields(body, "the body", ("package", "version", "day"), ("ecosystem",))
    a_day(body)
    a_package(body["package"])
    a_version(body["version"], an_ecosystem(body))


def apply_yank(conn, body, day):
    ecosystem, package, version = an_ecosystem(body), body["package"], body["version"]
    known, identity = release_of(conn, ecosystem, package, versions.key(ecosystem, version))
    if known is None:
        raise Refusal(409, "unknown_release", f"{ecosystem} {package} {version} is not released")
    if conn.execute("SELECT 1 FROM yanks WHERE ecosystem = ? AND package = ? AND identity = ?",
                    (ecosystem, package, identity)).fetchone():
        raise Refusal(409, "already_yanked", f"{ecosystem} {package} {known} is already yanked")
    conn.execute("INSERT INTO yanks (ecosystem, package, identity, day) VALUES (?, ?, ?, ?)",
                 (ecosystem, package, identity, str(day)))
    return 200, {"yank": {"ecosystem": ecosystem, "package": package, "version": known,
                          "day": day}}


def check_freeze_body(body):
    fields(body, "the body", ("deployment_id", "from", "until", "day"))
    day = a_day(body)
    an_id(body["deployment_id"], "deployment_id")
    start = an_int(body["from"], "from", day)
    an_int(body["until"], "until", start)


def apply_freeze(caller):
    def apply(conn, body, day):
        known_deployment(conn, body["deployment_id"], caller)
        conn.execute("INSERT INTO freezes (deployment_id, start, until, day) "
                     "VALUES (?, ?, ?, ?)", (body["deployment_id"], str(body["from"]),
                                             str(body["until"]), str(day)))
        return 201, {"freeze": {"deployment_id": body["deployment_id"], "from": body["from"],
                                "until": body["until"], "day": day}}
    return apply


def check_advisory_body(body):
    fields(body, "the body", ("advisory_id", "package", "ranges", "severity", "likelihood",
                              "day"), ("ecosystem",))
    a_day(body)
    ecosystem = an_ecosystem(body)
    an_id(body["advisory_id"], "advisory_id")
    a_package(body["package"])
    an_int(body["severity"], "severity", 0, 100)
    an_int(body["likelihood"], "likelihood", 0, 1000)
    ranges = body["ranges"]
    if not isinstance(ranges, list) or not 1 <= len(ranges) <= 10:
        raise invalid("ranges must hold 1 to 10 ranges")
    for one in ranges:
        a_range(one, ecosystem)


def apply_advisory(conn, body, day):
    advisory_id, ecosystem, package = body["advisory_id"], an_ecosystem(body), body["package"]
    if conn.execute("SELECT 1 FROM advisories WHERE advisory_id = ?",
                    (advisory_id,)).fetchone():
        raise Refusal(409, "already_exists", f"advisory {advisory_id} exists")
    ranges = [{"introduced": r["introduced"], "fixed": r["fixed"]} for r in body["ranges"]]
    text = json.dumps(ranges)
    conn.execute("INSERT INTO advisories (advisory_id, ecosystem, package, ranges, severity, "
                 "likelihood, published_day, exploited_day, amended_day, withdrawn_day, "
                 "flagged_day, published_ranges, published_severity) "
                 "VALUES (?, ?, ?, ?, ?, ?, ?, NULL, NULL, NULL, NULL, ?, ?)",
                 (advisory_id, ecosystem, package, text, body["severity"], body["likelihood"],
                  str(day), text, body["severity"]))
    parsed = parse_ranges(text, ecosystem)
    for deployment_id, version in conn.execute(
            "SELECT deployment_id, version FROM running WHERE ecosystem = ? AND package = ?",
            (ecosystem, package)).fetchall():
        if inside(versions.key(ecosystem, version), parsed):
            open_exposure(conn, deployment_id, advisory_id, ecosystem, package, version, day,
                          body["severity"])
    return 201, {"advisory": advisory_record(conn, advisory_id)}


def check_day_body(body):
    fields(body, "the body", ("day",))
    a_day(body)


def check_flag_body(body):
    """Stage 4, Exploits found late: `since`, a day from 0 to the flag's `day`."""
    fields(body, "the body", ("day",), ("since",))
    day = a_day(body)
    if "since" in body:
        an_int(body["since"], "since", 0, day)


def still_published(conn, advisory_id: str) -> None:
    if conn.execute("SELECT withdrawn_day FROM advisories WHERE advisory_id = ?",
                    (advisory_id,)).fetchone()[0] is not None:
        raise Refusal(409, "withdrawn", f"{advisory_id} is withdrawn")


def apply_exploited(advisory_id):
    def apply(conn, body, day):
        still_published(conn, advisory_id)
        row = conn.execute("SELECT exploited_day, published_day FROM advisories "
                           "WHERE advisory_id = ?", (advisory_id,)).fetchone()
        if row[0] is not None:
            raise Refusal(409, "already_exploited", f"{advisory_id} is already flagged")
        since = body.get("since", day)
        if since < int(row[1]):
            raise Refusal(409, "before_publication",
                          f"{advisory_id} was published on day {row[1]}")
        conn.execute("UPDATE advisories SET exploited_day = ?, flagged_day = ? "
                     "WHERE advisory_id = ?", (str(since), str(day), advisory_id))
        return 200, {"advisory": advisory_record(conn, advisory_id)}
    return apply


def check_amendment_body(ecosystem: str):
    """Stage 4: `day` and at least one of `ranges` and `severity`, each as in spec §7."""
    def check(body):
        fields(body, "the body", ("day",), ("ranges", "severity"))
        a_day(body)
        if "ranges" not in body and "severity" not in body:
            raise invalid("an amendment needs ranges or severity")
        if "severity" in body:
            an_int(body["severity"], "severity", 0, 100)
        if "ranges" in body:
            ranges = body["ranges"]
            if not isinstance(ranges, list) or not 1 <= len(ranges) <= 10:
                raise invalid("ranges must hold 1 to 10 ranges")
            for one in ranges:
                a_range(one, ecosystem)
    return check


def apply_amendment(advisory_id):
    """From the amendment on, the advisory has the new values: what it covers changes at
    this moment, which follows every moment already known, and the fix-by day of every
    exposure open to it follows its new severity (stage 4, rule 5)."""
    def apply(conn, body, day):
        still_published(conn, advisory_id)
        ecosystem, package, ranges, severity = conn.execute(
            "SELECT ecosystem, package, ranges, severity FROM advisories "
            "WHERE advisory_id = ?", (advisory_id,)).fetchone()
        if "ranges" in body:
            ranges = json.dumps([{"introduced": r["introduced"], "fixed": r["fixed"]}
                                 for r in body["ranges"]])
        severity = body.get("severity", severity)
        conn.execute("UPDATE advisories SET ranges = ?, severity = ?, amended_day = ? "
                     "WHERE advisory_id = ?", (ranges, severity, str(day), advisory_id))
        conn.execute("INSERT INTO amendments (seq, advisory_id, day, ranges, severity) "
                     "VALUES (?, ?, ?, ?, ?)",
                     (timeline.next_seq(conn), advisory_id, str(day), ranges, severity))
        parsed = parse_ranges(ranges, ecosystem)
        held = {row[0]: row for row in conn.execute(
            "SELECT deployment_id, ecosystem, package, version, opened_day, fix_by "
            "FROM exposures WHERE advisory_id = ?", (advisory_id,))}
        for deployment_id, version in conn.execute(
                "SELECT deployment_id, version FROM running WHERE ecosystem = ? AND "
                "package = ?", (ecosystem, package)).fetchall():
            if not inside(versions.key(ecosystem, version), parsed):
                continue
            if deployment_id in held:
                opened = int(held.pop(deployment_id)[4])
                conn.execute("UPDATE exposures SET fix_by = ? WHERE deployment_id = ? AND "
                             "advisory_id = ?", (str(opened + days_to_fix(severity)),
                                                 deployment_id, advisory_id))
            else:
                open_exposure(conn, deployment_id, advisory_id, ecosystem, package, version,
                              day, severity)
        for deployment_id, row in held.items():
            close_exposure(conn, deployment_id, advisory_id, row, day)
        return 200, {"advisory": advisory_record(conn, advisory_id)}
    return apply


def apply_withdrawal(advisory_id):
    """From the withdrawal on, the advisory exposes nothing."""
    def apply(conn, _body, day):
        still_published(conn, advisory_id)
        conn.execute("UPDATE advisories SET withdrawn_day = ? WHERE advisory_id = ?",
                     (str(day), advisory_id))
        for row in conn.execute(
                "SELECT deployment_id, ecosystem, package, version, opened_day, fix_by "
                "FROM exposures WHERE advisory_id = ?", (advisory_id,)).fetchall():
            close_exposure(conn, row[0], advisory_id, row, day)
        return 200, {"advisory": advisory_record(conn, advisory_id)}
    return apply


def check_scan_body(body):
    fields(body, "the body", ("day", "packages"))
    a_day(body)
    packages = body["packages"]
    if not isinstance(packages, list):
        raise invalid("packages must be a list")
    seen = set()
    for one in packages:
        fields(one, "a package", ("package", "version"), ("ecosystem",))
        ecosystem = an_ecosystem(one)
        a_package(one["package"])
        a_version(one["version"], ecosystem)
        if (ecosystem, one["package"]) in seen:
            raise invalid(f"{ecosystem} {one['package']} is listed twice")
        seen.add((ecosystem, one["package"]))


def apply_scan(deployment_id):
    def apply(conn, body, day):
        rows = []
        for one in body["packages"]:
            ecosystem = an_ecosystem(one)
            known, _identity = release_of(conn, ecosystem, one["package"],
                                          versions.key(ecosystem, one["version"]))
            if known is None:
                raise Refusal(409, "unknown_release",
                              f"{ecosystem} {one['package']} {one['version']} is not released")
            rows.append((deployment_id, ecosystem, one["package"], one["version"]))
        today = highest_day(conn)
        last = opt_int(conn.execute("SELECT last_scan_day FROM deployments "
                                    "WHERE deployment_id = ?", (deployment_id,)).fetchone()[0])
        conn.execute("INSERT INTO scans (seq, deployment_id, day, packages, noted) "
                     "VALUES (?, ?, ?, ?, ?)",
                     (timeline.next_seq(conn), deployment_id, str(day),
                      canonical(body["packages"]), str(max(day, today))))
        if last is None or day >= last:
            # The deployment's latest scan: what it runs from now on.
            conn.execute("DELETE FROM running WHERE deployment_id = ?", (deployment_id,))
            conn.executemany("INSERT INTO running (deployment_id, ecosystem, package, "
                             "version) VALUES (?, ?, ?, ?)", rows)
            conn.execute("UPDATE deployments SET last_scan_day = ? WHERE deployment_id = ?",
                         (str(day), deployment_id))
        if day >= today:
            rescan_exposures(conn, deployment_id, day)
        else:
            # A late scan: moments already known follow it, so work the deployment out
            # again from its first scan.
            timeline.rebuild(conn, deployment_id)
        return 200, {"deployment": deployment_record(conn, deployment_id)}
    return apply


def scan_stale(conn, day: int) -> bool:
    """Stage 4, Late scans: a scan may be dated up to 14 days before the highest accepted
    day, but not before the highest day of a stage-3 document this service took over."""
    floor = conn.execute("SELECT value FROM meta WHERE name = 'predecessor_floor'").fetchone()
    return day < highest_day(conn) - LATE or (floor is not None and day < int(floor[0]))


def check_acceptance_body(body):
    fields(body, "the body", ("deployment_id", "advisory_id", "until", "day"))
    day = a_day(body)
    an_id(body["deployment_id"], "deployment_id")
    an_id(body["advisory_id"], "advisory_id")
    an_int(body["until"], "until", day)


def apply_acceptance(caller):
    """Stage 4, Accepted risk: a team (its own deployments) or ops accepts an open exposure
    from the request's day to `until`."""
    def apply(conn, body, day):
        deployment_id, advisory_id = body["deployment_id"], body["advisory_id"]
        known_deployment(conn, deployment_id, caller)
        if conn.execute("SELECT 1 FROM exposures WHERE deployment_id = ? AND advisory_id = ?",
                        (deployment_id, advisory_id)).fetchone() is None:
            raise Refusal(409, "not_exposed",
                          f"{deployment_id} has no open exposure to {advisory_id}")
        conn.execute("INSERT INTO acceptances (deployment_id, advisory_id, from_day, "
                     "until_day) VALUES (?, ?, ?, ?)",
                     (deployment_id, advisory_id, str(day), str(body["until"])))
        return 201, {"acceptance": {"deployment_id": deployment_id, "advisory_id": advisory_id,
                                    "from": day, "until": body["until"]}}
    return apply


def check_change_body(body):
    fields(body, "the body", ("day",), ("criticality", "windows"))
    a_day(body)
    if "criticality" not in body and "windows" not in body:
        raise invalid("a change needs criticality or windows")
    if "criticality" in body:
        a_criticality(body["criticality"])
    if "windows" in body:
        some_windows(body["windows"])


def apply_change(deployment_id):
    def apply(conn, body, day):
        criticality = body.get("criticality")
        windows = json.dumps(body["windows"]) if "windows" in body else None
        if criticality is not None:
            conn.execute("UPDATE deployments SET criticality = ? WHERE deployment_id = ?",
                         (criticality, deployment_id))
        if windows is not None:
            conn.execute("UPDATE deployments SET windows = ? WHERE deployment_id = ?",
                         (windows, deployment_id))
        conn.execute("INSERT INTO changes (deployment_id, day, criticality, windows) "
                     "VALUES (?, ?, ?, ?)", (deployment_id, str(day), criticality, windows))
        return 200, {"deployment": deployment_record(conn, deployment_id)}
    return apply


def check_plan_body(body):
    fields(body, "the body", ("day", "slots"))
    a_day(body)
    an_int(body["slots"], "slots", 0, 1000)


def apply_plan(conn, body, day):
    if conn.execute("SELECT 1 FROM plans WHERE day = ?", (str(day),)).fetchone():
        raise Refusal(409, "already_planned", f"day {day} already has a plan")
    upgrades = Planner(conn, day, body["slots"]).plan()
    conn.execute("INSERT INTO plans (day, slots, upgrades) VALUES (?, ?, ?)",
                 (str(day), body["slots"], json.dumps(upgrades)))
    return 201, {"plan": {"day": day, "slots": body["slots"], "upgrades": upgrades}}


def change_state(conn, caller, path, headers, raw, check, apply, stale=None):  # pylint: disable=too-many-arguments,too-many-positional-arguments
    """The tail of every state-changing request, in spec §4's order: the body, a repeated
    key (§12), stale_time (§3, or `stale` for a scan), then the state the request needs."""
    body = parse_body(raw)
    check(body)
    key = header(headers, "Idempotency-Key")
    if not isinstance(key, str) or not 1 <= len(key) <= 200:
        raise invalid("an Idempotency-Key header of 1 to 200 characters is required")
    text = canonical(body)
    seen = conn.execute("SELECT path, body, status, response FROM responses "
                        "WHERE caller = ? AND idem_key = ?", (caller, key)).fetchone()
    if seen is not None:
        if seen[0] != path or seen[1] != text:
            raise Refusal(409, "idempotency_key_reuse",
                          "this key was used with another body or path")
        return seen[2], json.loads(seen[3])
    day = body["day"]
    try:
        if (stale(conn, day) if stale else day < highest_day(conn)):
            raise Refusal(409, "stale_time", "day is before the latest accepted day")
        status, answer = apply(conn, body, day)
    except Refusal as refusal:
        status, answer = refusal.answer()
    if status in (200, 201) and day > highest_day(conn):
        conn.execute("UPDATE meta SET value = ? WHERE name = 'day'", (str(day),))
    conn.execute("INSERT INTO responses (caller, idem_key, path, body, status, response) "
                 "VALUES (?, ?, ?, ?, ?, ?)", (caller, key, path, text, status,
                                               json.dumps(answer)))
    return status, answer


def list_exposures(conn, caller: str, query: dict) -> dict:
    limit = 100
    if "limit" in query:
        if not re.fullmatch(r"[0-9]{1,4}", query["limit"]) or \
                not 1 <= int(query["limit"]) <= 500:
            raise invalid("limit must be 1 to 500")
        limit = int(query["limit"])
    after = None
    if "after" in query:
        parts = query["after"].split("/")
        if len(parts) != 2 or not all(IDENT.fullmatch(p) for p in parts):
            raise invalid("after must be <deployment_id>/<advisory_id>")
        after = parts
    as_of = an_as_of(conn, query)
    known = a_known(conn, query, as_of)
    if "ecosystem" in query and query["ecosystem"] not in ECOSYSTEMS:
        raise invalid("ecosystem must be one of " + ", ".join(ECOSYSTEMS))
    if as_of is not None:
        if "deployment_id" in query:
            known_deployment(conn, query["deployment_id"], caller)
        rows, more = history.exposures_at(
            conn, as_of, known=known, ecosystem=query.get("ecosystem"),
            deployment_id=query.get("deployment_id"),
            team_id=caller[5:] if caller.startswith("team:") else None,
            after=tuple(after) if after else None, limit=limit)
        return {"exposures": rows, "has_more": more}
    where, params = [], []
    if "ecosystem" in query:
        where.append("e.ecosystem = ?")
        params.append(query["ecosystem"])
    if "deployment_id" in query:
        known_deployment(conn, query["deployment_id"], caller)
        where.append("e.deployment_id = ?")
        params.append(query["deployment_id"])
    if caller.startswith("team:"):
        where.append("d.team_id = ?")
        params.append(caller[5:])
    if after:
        where.append("(e.deployment_id > ? OR (e.deployment_id = ? AND e.advisory_id > ?))")
        params += [after[0], after[0], after[1]]
    rows = exposure_rows(conn, ("WHERE " + " AND ".join(where)) if where else "",
                         tuple(params) + (limit + 1,), "LIMIT ?")
    today = highest_day(conn)
    rows = rows[:limit + 1]
    via = running_via(conn, sorted({r[0] for r in rows[:limit]}))
    accepted = history.accepted_on(conn, today)
    return {"exposures": [exposure_record(r, today, via[r[0]].get((r[2], r[3]), []),
                                          accepted.get((r[0], r[1])))
                          for r in rows[:limit]],
            "has_more": len(rows) > limit}


def an_as_of(conn, query: dict):
    """Stage 3, "Reading the past": the `as_of` day, None when absent, or 422. A day from
    the earliest readable one (0, or the highest day of a stage-1 or stage-2 document this
    service took over) to the highest accepted day."""
    if "as_of" not in query:
        return None
    text = query["as_of"]
    if not re.fullmatch(r"0|[1-9][0-9]*", text, re.ASCII):
        raise invalid("as_of must be a day")
    day = int(text)
    floor = conn.execute("SELECT value FROM meta WHERE name = 'as_of_floor'").fetchone()
    if day > highest_day(conn) or (floor is not None and day < int(floor[0])):
        raise invalid("as_of is outside the days this service can read")
    return day


def a_known(conn, query: dict, as_of):
    """Stage 4, Reading what was known: `known`, a day from `as_of` to the highest accepted
    day and not before the highest day of a stage-3 document this service took over; None
    when absent; 422 otherwise, or when it comes without `as_of`."""
    if "known" not in query:
        return None
    text = query["known"]
    if as_of is None or not re.fullmatch(r"0|[1-9][0-9]*", text, re.ASCII):
        raise invalid("known must be a day, together with as_of")
    day = int(text)
    floor = conn.execute("SELECT value FROM meta WHERE name = 'predecessor_floor'").fetchone()
    if not as_of <= day <= highest_day(conn) or (floor is not None and day < int(floor[0])):
        raise invalid("known is outside the days this service can read")
    return day


def _before(column: str, compare: str) -> str:
    """SQL: the decimal-text day in `column` compares to :today by `compare` (< or <=).
    Days carry no leading zeros, so a shorter text is a smaller number."""
    return (f"(length({column}) < length(:today) OR "
            f"(length({column}) = length(:today) AND {column} {compare} :today))")


SUMMARY = f"""
SELECT count(*), ifnull(sum(late AND NOT okay), 0), ifnull(sum(flagged), 0),
       ifnull(sum(CASE WHEN okay THEN 0 ELSE
                  base * (CASE WHEN hit THEN {EXPLOITED} ELSE 1 END)
                       * (CASE WHEN late THEN {OVERDUE} ELSE 1 END) END), 0)
FROM (SELECT d.criticality * a.severity AS base,
             {_before("e.fix_by", "<")} AS late,
             a.exploited_day IS NOT NULL AS flagged,
             (a.exploited_day IS NOT NULL AND {_before("a.exploited_day", "<=")}) AS hit,
             EXISTS (SELECT 1 FROM acceptances c WHERE c.deployment_id = e.deployment_id
                     AND c.advisory_id = e.advisory_id
                     AND {_before("c.from_day", "<=")}
                     AND NOT {_before("c.until_day", "<")}) AS okay
      FROM exposures e
      JOIN advisories a ON a.advisory_id = e.advisory_id
      JOIN deployments d ON d.deployment_id = e.deployment_id)
"""


def summary(conn) -> dict:
    """Spec §11 as of the highest accepted day, an accepted exposure weighing nothing and
    never overdue (stage 4). Days compare exactly as decimal text; each weight is at most
    5 x 100 x 10 x 5, so the sums stay far inside SQLite's integers."""
    today = highest_day(conn)
    count, overdue, exploited, risk = conn.execute(SUMMARY, {"today": str(today)}).fetchone()
    return {"day": today, "open_exposures": count, "overdue": overdue,
            "exploited_open": exploited, "risk": risk}


# --- routing ------------------------------------------------------------------------------

def handle(conn, method: str, target: str, headers, raw_body: bytes):
    """Answer one request: (status, JSON-compatible body, or None for no body)."""
    try:
        return route(conn, method.upper(), target, headers, raw_body or b"")
    except Refusal as refusal:
        return refusal.answer()


def wrong_method() -> Refusal:
    return Refusal(405, "method_not_allowed", "this path does not take that method")


def route(conn, method, target, headers, raw):  # pylint: disable=too-many-return-statements,too-many-branches
    split = urlsplit(target)
    parts = [unquote(p) for p in split.path.split("/")[1:]]
    query = {}
    for name, value in parse_qsl(split.query, keep_blank_values=True):
        query.setdefault(name, value)

    if parts == ["health"]:
        if method != "GET":
            raise wrong_method()
        return 200, {"status": "ok"}
    if parts[:1] == ["_test"] and len(parts) == 2:
        return test_route(conn, method, parts[1], raw)

    known = {("tokens",), ("releases",), ("advisories",), ("plans",), ("summary",),
             ("exposures",), ("yanks",), ("freezes",), ("acceptances",)}
    shape = tuple(parts)
    if shape not in known and not (
            len(parts) == 2 and parts[0] in ("advisories", "deployments") or
            len(parts) == 3 and (parts[0], parts[2]) in (("advisories", "exploited"),
                                                         ("advisories", "amendments"),
                                                         ("advisories", "withdrawal"),
                                                         ("deployments", "scans"),
                                                         ("deployments", "changes"))):
        raise not_found("no such path")
    if any(not p for p in parts):
        raise not_found("no such path")

    caller = authenticate(conn, headers)
    path = split.path

    if len(parts) == 1:
        name = parts[0]
        if name == "summary":
            if method != "GET":
                raise wrong_method()
            permit(caller, "ops")
            as_of = an_as_of(conn, query)
            known = a_known(conn, query, as_of)
            return 200, summary(conn) if as_of is None else \
                history.summary_at(conn, as_of, known)
        if name == "exposures":
            if method != "GET":
                raise wrong_method()
            permit(caller, "ops", "team")
            return 200, list_exposures(conn, caller, query)
        if method != "POST":
            raise wrong_method()
        if name == "tokens":
            permit(caller, "ops")
            return change_state(conn, caller, path, headers, raw, check_tokens_body,
                                apply_tokens)
        if name == "releases":
            permit(caller, "feed")
            return change_state(conn, caller, path, headers, raw, check_release_body,
                                apply_release)
        if name == "advisories":
            permit(caller, "feed")
            return change_state(conn, caller, path, headers, raw, check_advisory_body,
                                apply_advisory)
        if name == "yanks":
            permit(caller, "feed")
            return change_state(conn, caller, path, headers, raw, check_yank_body, apply_yank)
        if name == "freezes":
            permit(caller, "ops", "team")
            return change_state(conn, caller, path, headers, raw, check_freeze_body,
                                apply_freeze(caller))
        if name == "acceptances":
            permit(caller, "ops", "team")
            return change_state(conn, caller, path, headers, raw, check_acceptance_body,
                                apply_acceptance(caller))
        permit(caller, "ops")                                       # plans
        return change_state(conn, caller, path, headers, raw, check_plan_body, apply_plan)

    kind, ident = parts[0], parts[1]
    if len(parts) == 2:
        if method != "GET":
            raise wrong_method()
        if kind == "advisories":
            permit(caller, "ops")
            if conn.execute("SELECT 1 FROM advisories WHERE advisory_id = ?",
                            (ident,)).fetchone() is None:
                raise not_found(f"no advisory {ident}")
            return 200, {"advisory": advisory_record(conn, ident)}
        permit(caller, "ops", "team")
        known_deployment(conn, ident, caller)
        as_of = an_as_of(conn, query)
        return 200, {"deployment": deployment_record(conn, ident) if as_of is None
                     else history.deployment_at(conn, ident, as_of)}

    if method != "POST":
        raise wrong_method()
    action = parts[2]
    if kind == "advisories":
        permit(caller, "feed")
        row = conn.execute("SELECT ecosystem FROM advisories WHERE advisory_id = ?",
                           (ident,)).fetchone()
        if row is None:
            raise not_found(f"no advisory {ident}")
        if action == "amendments":
            return change_state(conn, caller, path, headers, raw,
                                check_amendment_body(row[0]), apply_amendment(ident))
        if action == "withdrawal":
            return change_state(conn, caller, path, headers, raw, check_day_body,
                                apply_withdrawal(ident))
        return change_state(conn, caller, path, headers, raw, check_flag_body,
                            apply_exploited(ident))
    if action == "scans":
        permit(caller, "scanner")
        known_deployment(conn, ident)
        return change_state(conn, caller, path, headers, raw, check_scan_body,
                            apply_scan(ident), stale=scan_stale)
    permit(caller, "ops")
    known_deployment(conn, ident)
    return change_state(conn, caller, path, headers, raw, check_change_body,
                        apply_change(ident))


def test_route(conn, method, name, raw):
    if name == "reset":
        if method != "POST":
            raise wrong_method()
        do_reset(conn, parse_body(raw))
        return 204, None
    if name == "export":
        if method != "GET":
            raise wrong_method()
        return 200, do_export(conn)
    if name == "import":
        if method != "POST":
            raise wrong_method()
        do_import(conn, raw)
        return 204, None
    raise not_found("no such path")
