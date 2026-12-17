"""Take over a stage-2 export into stage-3 tables.

Unsigned: the stage-2 image key is not this image's. Responses are copied unchanged.
Releases require nothing. Ecosystems stay as exported. as_of_floor is the document's
highest accepted day.
"""
from __future__ import annotations

import json
import re
from urllib.parse import unquote

import migration
import versions

STAGE_2_VERSION = 2
FORMAT = "exposure-state"

COLUMNS = {
    "meta": ("name", "value"),
    "tokens": ("token", "caller", "active"),
    "teams": ("team_id",),
    "deployments": ("deployment_id", "team_id", "criticality", "windows", "last_scan_day"),
    "running": ("deployment_id", "ecosystem", "package", "version"),
    "scans": ("seq", "deployment_id", "day", "packages"),
    "changes": ("seq", "deployment_id", "day", "criticality", "windows"),
    "grants": ("seq", "caller", "token", "day"),
    "releases": ("ecosystem", "package", "version", "identity", "day"),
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
    "meta": "tt", "tokens": "tti", "teams": "t", "deployments": ("t", "t", "i", "j", "d?"),
    "running": "tttt", "scans": ("i", "t", "d", "j"), "changes": ("i", "t", "d", "i?", "j?"),
    "grants": ("i", "t", "t", "d"), "releases": ("t", "t", "t", "j", "d"),
    "yanks": ("t", "t", "j", "d"), "freezes": ("i", "t", "d", "d", "d"),
    "advisories": ("t", "t", "t", "j", "i", "i", "d", "d?"),
    "exposures": ("t", "t", "t", "t", "t", "d", "d"),
    "closed_exposures": ("i", "t", "t", "t", "t", "t", "d", "d", "d"),
    "plans": ("d", "i", "j"), "responses": ("t", "t", "t", "j", "i", "j"),
}


class Unfit(Exception):
    """The document is not a stage-2 export this service can take over."""


def from_stage_2(document: dict) -> dict:
    """Validate a stage-2 document and return stage-3 tables. Raises Unfit."""
    try:
        tables = _checked(document)
    except Unfit:
        raise
    except (TypeError, ValueError, KeyError, AttributeError, IndexError, RecursionError,
            UnicodeError):
        raise Unfit("the state does not hold together") from None
    return upgrade(tables)


def upgrade(tables2: dict) -> dict:
    """Stage-2 tables to stage-3 tables. Adds requires, first_* and as_of_floor."""
    tables = {name: [list(row) for row in rows] for name, rows in tables2.items()}
    tables["releases"] = [list(row) + ["[]"] for row in tables["releases"]]
    widened = []
    for row in tables["deployments"]:
        widened.append(list(row) + [row[2], row[3]])
    tables["deployments"] = widened
    day = tables["meta"][0][1]
    tables["meta"] = [list(row) for row in tables["meta"]] + [["as_of_floor", day]]
    return tables


def need(condition, message: str) -> None:
    if not condition:
        raise Unfit(message)


def _checked(document: dict) -> dict:
    need(isinstance(document, dict), "not a document")
    need(set(document) == {"format", "version", "tables", "checksum"}, "not a stage-2 document")
    need(document["format"] == FORMAT and type(document["version"]) is int and
         document["version"] == STAGE_2_VERSION, "not a stage-2 document")
    need(isinstance(document["checksum"], str) and
         re.fullmatch(r"[0-9a-f]{64}", document["checksum"], re.ASCII), "a malformed checksum")
    tables = document["tables"]
    need(isinstance(tables, dict) and set(tables) == set(COLUMNS), "not the stage-2 tables")
    for table, columns in COLUMNS.items():
        rows = tables[table]
        need(isinstance(rows, list) and all(
            isinstance(row, list) and len(row) == len(columns) and
            all(migration._cell_ok(cell, kind) for cell, kind in zip(row, KINDS[table]))
            for row in rows), f"malformed {table} rows")
    need([row[0] for row in tables["meta"]] == ["day"], "meta must hold the day alone")
    need(re.fullmatch(r"0|[1-9][0-9]*", tables["meta"][0][1]), "the day is not a day")
    today = int(tables["meta"][0][1])
    _consistent(tables, today)
    return tables


def _past(text, today: int, what: str) -> None:
    need(int(text) <= today, f"{what} is after the highest accepted day")


def _consistent(tables: dict, today: int) -> None:
    teams = {row[0] for row in tables["teams"]}
    need(len(teams) == len(tables["teams"]), "team ids repeat")
    deployments = {}
    for deployment_id, team_id, criticality, windows, last_scan in tables["deployments"]:
        need(deployment_id not in deployments and team_id in teams, "a deployment is unknown")
        need(1 <= criticality <= 5, "criticality is out of range")
        json.loads(windows)
        if last_scan is not None:
            _past(last_scan, today, "a scan")
        deployments[deployment_id] = team_id
    for table in ("scans", "changes", "grants", "closed_exposures", "freezes"):
        seqs = [row[0] for row in tables[table]]
        need(len(set(seqs)) == len(seqs), f"{table} numbers repeat")
    for ecosystem, package, version, identity, day in tables["releases"]:
        need(ecosystem in versions.ECOSYSTEMS, "a release names no ecosystem")
        need(identity == versions.identity(ecosystem, version), "a release identity does not match")
        _past(day, today, "a release")
    for row in tables["running"]:
        need(row[1] in versions.ECOSYSTEMS and row[0] in deployments, "running names no deployment")
    for _seq, deployment_id, day, packages in tables["scans"]:
        need(deployment_id in deployments, "a scan names an unknown deployment")
        _past(day, today, "a scan")
        json.loads(packages)
    for _seq, deployment_id, day, criticality, windows in tables["changes"]:
        need(deployment_id in deployments, "a change names an unknown deployment")
        _past(day, today, "a change")
        need(criticality is None or 1 <= criticality <= 5, "criticality is out of range")
        if windows is not None:
            json.loads(windows)
    for row in tables["responses"]:
        json.loads(row[3])
        json.loads(row[5])
    for row in tables["exposures"]:
        need(row[0] in deployments and row[2] in versions.ECOSYSTEMS, "an exposure is unknown")
        _past(row[5], today, "an exposure")
    for row in tables["closed_exposures"]:
        need(row[1] in deployments, "a closed exposure is unknown")
        _past(row[8], today, "a closed exposure")
    for row in tables["advisories"]:
        need(row[1] in versions.ECOSYSTEMS, "an advisory names no ecosystem")
        _past(row[6], today, "an advisory")
        if row[7] is not None:
            _past(row[7], today, "an exploit flag")
    for row in tables["plans"]:
        _past(row[0], today, "a plan")
        json.loads(row[2])
    _events(tables, deployments)
    _rule_now(tables)
    _cached(tables, today)


def _events(tables: dict, deployments: dict) -> None:
    """Scan, release and exposure rows agree, and cached responses keep their identity.
    A body imported from stage 1 may omit ecosystem; that is still accepted."""
    released = {}
    for ecosystem, package, version, identity, _day in tables["releases"]:
        released.setdefault((ecosystem, package), set()).add((identity, version))
    latest = {}
    for seq, deployment_id, day, packages in sorted(tables["scans"]):
        parsed = json.loads(packages)
        seen = set()
        for item in parsed:
            need(isinstance(item, dict), "a scan package is not an object")
            ecosystem = item.get("ecosystem", "plain")
            package, version = item.get("package"), item.get("version")
            need(ecosystem in versions.ECOSYSTEMS and isinstance(package, str) and
                 isinstance(version, str), "a scan package is not a package")
            need((ecosystem, package) not in seen, "a scan lists a package twice")
            seen.add((ecosystem, package))
            identity = versions.identity(ecosystem, version)
            known = released.get((ecosystem, package), ())
            need(any(got == identity for got, _text in known),
                 "a scan names a version that is not released")
        latest[deployment_id] = (day, parsed)
    running = {}
    for deployment_id, ecosystem, package, version in tables["running"]:
        running.setdefault(deployment_id, {})[(ecosystem, package)] = version
    for deployment_id, _team, _crit, _windows, last_scan in tables["deployments"]:
        scanned = latest.get(deployment_id)
        if last_scan is None:
            need(scanned is None and deployment_id not in running, "a scan is missing its day")
        else:
            need(scanned is not None and scanned[0] == last_scan, "last_scan_day is not the latest scan")
            got = running.get(deployment_id, {})
            want = {(item.get("ecosystem", "plain"), item["package"]): item["version"]
                    for item in scanned[1]}
            need(got == want, "running does not match the latest scan")
    advisories = {row[0]: (row[1], row[2]) for row in tables["advisories"]}
    for row in tables["exposures"]:
        need(advisories.get(row[1]) == (row[2], row[3]), "an exposure does not match its advisory")
    for row in tables["closed_exposures"]:
        need(advisories.get(row[2]) == (row[3], row[4]), "a closed exposure does not match its advisory")
        need(int(row[6]) <= int(row[8]), "an exposure closes before it opens")
    seen = set()
    for caller, idem_key, path, body, status, response in tables["responses"]:
        need((caller, idem_key) not in seen, "a cached response repeats a key")
        seen.add((caller, idem_key))
        need(isinstance(path, str) and path.startswith("/"), "a cached response has no path")
        need(isinstance(status, int), "a cached response has no status")
        json.loads(body)
        json.loads(response)


def _holds(ecosystem: str, version: str, ranges: str) -> bool:
    at = versions.key(ecosystem, version)
    keys = []
    for one in json.loads(ranges):
        low = None if one["introduced"] is None else versions.key(ecosystem, one["introduced"])
        high = None if one["fixed"] is None else versions.key(ecosystem, one["fixed"])
        keys.append((low, high))
    return versions.inside(at, keys)


def _rule_now(tables: dict) -> None:
    """Open exposures are exactly rule 2 at each deployment's latest scan."""
    running = {}
    for deployment_id, ecosystem, package, version in tables["running"]:
        running.setdefault(deployment_id, {})[(ecosystem, package)] = version
    want = {}
    for deployment_id, packages in running.items():
        for (ecosystem, package), version in packages.items():
            for advisory_id, adv_eco, adv_pkg, ranges, *_rest in tables["advisories"]:
                if (adv_eco, adv_pkg) == (ecosystem, package) and \
                        _holds(ecosystem, version, ranges):
                    want[(deployment_id, advisory_id)] = (ecosystem, package, version)
    got = {(row[0], row[1]): (row[2], row[3], row[4]) for row in tables["exposures"]}
    need(got == want, "exposures are not rule 2 at the latest scan")


def _eco(item: dict, request: dict | None = None) -> str:
    """A stage-1 body may omit ecosystem; that means plain."""
    if "ecosystem" in item:
        return item["ecosystem"]
    if request is not None and "ecosystem" in request:
        return request["ecosystem"]
    return "plain"


def _pkgs(items) -> list:
    need(isinstance(items, list), "a cached package list is not a list")
    return [(_eco(item), item.get("package"), item.get("version")) for item in items]


def _canon(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _plans_equal(answer, stored) -> bool:
    """Exact order and multiplicity. Ecosystem is filled only when a record omits it."""
    need(isinstance(answer, list) and isinstance(stored, list), "a plan upgrade list is not a list")
    if any(isinstance(item, dict) and "ecosystem" not in item for item in answer):
        stored = [{**item, "ecosystem": item.get("ecosystem", "plain")} if isinstance(item, dict)
                  else item for item in stored]
        answer = [{**item, "ecosystem": "plain"} if isinstance(item, dict) else item
                  for item in answer]
    return _canon(answer) == _canon(stored)


def _int(value, what: str) -> int:
    need(type(value) is int, f"a cached {what} is not an integer")
    return value


def _role(caller: str, kind: str, deployment_id: str | None, deployments: dict) -> None:
    if kind == "freezes":
        if caller == "ops":
            return
        need(caller.startswith("team:") and deployment_id in deployments and
             deployments[deployment_id][1] == caller[5:],
             "a freeze success was made by a caller its route refuses")
        return
    roles = {"tokens": "ops", "plans": "ops", "changes": "ops", "releases": "feed",
             "yanks": "feed", "advisories": "feed", "exploited": "feed", "scans": "scanner"}
    need(caller == roles[kind], f"a {kind} success was made by a caller its route refuses")


def _match(caller, path, status, request, answer, releases, by_identity, yanks, freezes,
           advisories, scans, changes, grants, plans, deployments) -> None:
    if path == "/releases" and status == 201:
        _role(caller, "releases", None, deployments)
        record = answer.get("release", {})
        ecosystem = _eco(record, request)
        need(record.get("package") == request.get("package") and
             record.get("version") == request.get("version") and
             _int(record.get("day"), "day") == _int(request.get("day"), "day"),
             "a release answer differs from its request")
        stored = releases.get((ecosystem, record.get("package"), record.get("version")))
        need(stored is not None and stored[2] == record.get("day"),
             "a release success has no record")
        return
    if path == "/yanks" and status == 200:
        _role(caller, "yanks", None, deployments)
        record = answer.get("yank", {})
        ecosystem = _eco(record, request)
        need(record.get("package") == request.get("package") and
             _int(record.get("day"), "day") == _int(request.get("day"), "day"),
             "a yank answer differs from its request")
        text = by_identity.get((ecosystem, record.get("package"),
                                versions.identity(ecosystem, record.get("version"))))
        need(text == record.get("version") and
             (ecosystem, record.get("package"), versions.identity(ecosystem, text),
              record.get("day")) in yanks, "a yank success has no record")
        return
    if path == "/freezes" and status == 201:
        record = answer.get("freeze", {})
        _role(caller, "freezes", record.get("deployment_id"), deployments)
        need(record.get("deployment_id") == request.get("deployment_id") and
             _int(record.get("from"), "from") == _int(request.get("from"), "from") and
             _int(record.get("until"), "until") == _int(request.get("until"), "until") and
             _int(record.get("day"), "day") == _int(request.get("day"), "day"),
             "a freeze answer differs from its request")
        need((record.get("deployment_id"), record.get("from"), record.get("until"),
              record.get("day")) in freezes, "a freeze success has no record")
        return
    if path == "/plans" and status == 201:
        _role(caller, "plans", None, deployments)
        record = answer.get("plan", {})
        need(_int(record.get("day"), "day") == _int(request.get("day"), "day") and
             _int(record.get("slots"), "slots") == _int(request.get("slots"), "slots"),
             "a plan answer differs from its request")
        stored = plans.get((record.get("day"), record.get("slots")))
        need(stored is not None and _plans_equal(record.get("upgrades"), stored),
             "a plan success has no record")
        return
    if path == "/tokens" and status == 200:
        _role(caller, "tokens", None, deployments)
        record = answer.get("token", {})
        need(_int(record.get("day"), "day") == _int(request.get("day"), "day"),
             "a token answer differs from its request")
        who = "team:" + record["team_id"] if "team_id" in record else record.get("role")
        need((who, request.get("token"), record.get("day")) in grants,
             "a token success has no record")
        return
    if path == "/advisories" and status == 201:
        _role(caller, "advisories", None, deployments)
        _advisory(answer.get("advisory", {}), request, advisories, exploited=False)
        return
    parts = [unquote(part) for part in path.split("/")]
    if len(parts) == 4 and parts[1] == "advisories" and parts[3] == "exploited" and status == 200:
        _role(caller, "exploited", None, deployments)
        _advisory(answer.get("advisory", {}), request, advisories, exploited=True)
        return
    if len(parts) == 4 and parts[1] == "deployments" and parts[3] in ("scans", "changes"):
        _role(caller, parts[3], parts[2], deployments)
        _deployment(parts[2], parts[3], request, answer.get("deployment", {}),
                    scans, changes, deployments)
        return
    need(False, "a cached success has no stage-2 path")


def _advisory(record, request, advisories, exploited: bool) -> None:
    row = advisories.get(record.get("advisory_id"))
    need(row is not None, "an advisory success has no record")
    ecosystem = _eco(record, request)
    if not exploited:
        need(record.get("package") == request.get("package") and
             record.get("severity") == request.get("severity") and
             record.get("likelihood") == request.get("likelihood") and
             record.get("ranges") == request.get("ranges") and
             record.get("advisory_id") == request.get("advisory_id"),
             "an advisory answer differs from its request")
    need(ecosystem == row[1] and record.get("package") == row[2] and
         record.get("ranges") == json.loads(row[3]) and record.get("severity") == row[4] and
         record.get("likelihood") == row[5] and record.get("published_day") == int(row[6]),
         "an advisory success has no record")
    if exploited:
        exploited_day = None if row[7] is None else int(row[7])
        need(record.get("exploited_day") == exploited_day == request.get("day"),
             "an exploit success has no record")
    else:
        need(record.get("exploited_day") is None, "a publication success shows an exploit flag")


def _deployment(deployment_id, kind, request, record, scans, changes, deployments) -> None:
    row = deployments.get(deployment_id)
    need(row is not None and record.get("deployment_id") == deployment_id and
         record.get("team_id") == row[1], "a deployment success has no record")
    day = request.get("day")
    history = changes.get(deployment_id, [])
    if kind == "scans":
        want = _pkgs(request.get("packages"))
        stored = [packages for scanned, packages in scans.get(deployment_id, [])
                  if scanned == day and _pkgs(packages) == want]
        need(stored and sorted(_pkgs(record.get("packages"))) == sorted(want) and
             record.get("last_scan_day") == day, "a scan success has no record")
    else:
        own = [item for item in history if item[0] == day and
               (item[1] == request.get("criticality") if "criticality" in request else True) and
               (item[2] == request.get("windows") if "windows" in request else
                "windows" not in request)]
        need(own, "a change success has no record")
        if "criticality" in request:
            need(record.get("criticality") == request["criticality"],
                 "a change success has no record")
        if "windows" in request:
            need(record.get("windows") == request["windows"],
                 "a change success has no record")


def _cached(tables: dict, today: int) -> None:
    """A cached success matches a stored record. A stage-1 body may omit ecosystem."""
    releases = {(row[0], row[1], row[2]): (row[2], row[3], int(row[4]))
                for row in tables["releases"]}
    by_identity = {(row[0], row[1], row[3]): row[2] for row in tables["releases"]}
    yanks = {(row[0], row[1], row[2], int(row[3])) for row in tables["yanks"]}
    freezes = {(row[1], int(row[2]), int(row[3]), int(row[4])) for row in tables["freezes"]}
    advisories = {row[0]: row for row in tables["advisories"]}
    scans = {}
    for _seq, deployment_id, day, packages in tables["scans"]:
        scans.setdefault(deployment_id, []).append((int(day), json.loads(packages)))
    changes = {}
    for _seq, deployment_id, day, criticality, windows in tables["changes"]:
        changes.setdefault(deployment_id, []).append(
            (int(day), criticality, None if windows is None else json.loads(windows)))
    grants = {(row[1], row[2], int(row[3])) for row in tables["grants"]}
    plans = {(int(row[0]), row[1]): json.loads(row[2]) for row in tables["plans"]}
    deployments = {row[0]: row for row in tables["deployments"]}
    for caller, _key, path, body, status, response in tables["responses"]:
        if status not in (200, 201):
            continue
        request, answer = json.loads(body), json.loads(response)
        need(isinstance(request, dict) and isinstance(answer, dict),
             "a cached success is not an object")
        if "day" in request:
            need(type(request["day"]) is int and 0 <= request["day"] <= today,
                 "a cached success is after the highest accepted day")
        _match(caller, path, status, request, answer, releases, by_identity, yanks, freezes,
               advisories, scans, changes, grants, plans, deployments)
