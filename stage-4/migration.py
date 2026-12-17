"""Exposure, stage 2: taking over the state of a stage-1 service (stage 2, "Upgrades").

A stage-1 export is signed with a key that only its own image holds, so this service cannot
check its signature. It checks the document instead: its shape, the type of every cell, and
that the state is one the stage-1 service could have reached. That means every reference
resolves, the running versions are released and match each deployment's latest scan, the
open exposures are exactly those rule 2 gives, fix-by days follow the severity bands, and
the token history and the completed responses agree with the records. A document that fails
any check is refused (422) and nothing changes.

What this cannot do is prove where the document came from. Someone who knows the stage-1
format can write a consistent state by hand, and it will be accepted as if a stage-1
service had exported it. The checks bound what such a document can do: it can describe only
a state the stage-1 API could have produced, never a broken one. Native stage-2 snapshots
stay signed (service.py).

from_stage_1(document) -> the stage-2 tables, every package in `plain`; or raises Unfit.
"""
from __future__ import annotations

import json
import re
from bisect import bisect_left
from urllib.parse import unquote

import versions

STAGE_1_VERSION = 1

COLUMNS = {
    "meta": 2, "tokens": 3, "teams": 1, "deployments": 5, "running": 3, "scans": 4,
    "changes": 5, "grants": 4, "releases": 6, "advisories": 7, "exposures": 6,
    "closed_exposures": 8, "plans": 3, "responses": 6,
}
KINDS = {
    "meta": ("t", "d"), "tokens": "tti", "teams": "t", "deployments": ("t", "t", "i", "j", "d?"),
    "running": "ttt", "scans": ("i", "t", "d", "j"), "changes": ("i", "t", "d", "i?", "j?"),
    "grants": ("i", "t", "t", "d"), "releases": ("t", "t", "d", "i", "i", "i"),
    "advisories": ("t", "t", "j", "i", "i", "d", "d?"),
    "exposures": ("t", "t", "t", "t", "d", "d"),
    "closed_exposures": ("i", "t", "t", "t", "t", "d", "d", "d"),
    "plans": ("d", "i", "j"), "responses": ("t", "t", "t", "j", "i", "j"),
}
PACKAGE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
IDENT = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
DAY = re.compile(r"0|[1-9][0-9]*")
BANDS = ((90, 7), (70, 30), (40, 90), (0, 180))
# What each stage-1 path answers on success: status and the record's name.
ROLE = {"tokens": "ops", "releases": "feed", "advisories": "feed", "exploited": "feed",
        "scans": "scanner", "changes": "ops", "plans": "ops"}
SUCCESS = {"tokens": (200, "token"), "releases": (201, "release"),
           "advisories": (201, "advisory"), "exploited": (200, "advisory"),
           "scans": (200, "deployment"), "changes": (200, "deployment"),
           "plans": (201, "plan")}
REFUSALS = {"not_found": 404, "token_taken": 409, "already_released": 409,
            "already_exists": 409, "already_exploited": 409, "unknown_release": 409,
            "already_planned": 409, "stale_time": 409}


class Unfit(Exception):
    """The document is not a stage-1 export this service can take over."""


def need(condition, message: str) -> None:
    if not condition:
        raise Unfit(message)


def canonical(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _cell_ok(cell, kind: str) -> bool:
    if cell is None:
        return kind.endswith("?")
    kind = kind.rstrip("?")
    if kind == "i":
        return type(cell) is int and -2 ** 63 <= cell < 2 ** 63  # pylint: disable=unidiomatic-typecheck
    if not isinstance(cell, str):
        return False
    if kind == "d":
        return DAY.fullmatch(cell) is not None
    if kind == "j":
        try:
            _json(cell)
        except (ValueError, UnicodeError, RecursionError):
            return False
    return True


def _no_constant(name):
    raise ValueError(name)


def _json(text: str):
    """JSON text as stage 1 wrote it: no NaN or Infinity, and no lone surrogate."""
    value = json.loads(text, parse_constant=_no_constant)
    json.dumps(value, ensure_ascii=False).encode("utf-8")
    return value


def _plain(text) -> tuple:
    try:
        return versions.key("plain", text)
    except (ValueError, TypeError):
        raise Unfit(f"{text!r} is not a plain version") from None


def _ident(value, what: str) -> str:
    need(isinstance(value, str) and IDENT.fullmatch(value), f"{what} is not an id")
    return value


def _package(value) -> str:
    need(isinstance(value, str) and PACKAGE.fullmatch(value), "not a package name")
    return value


def _windows(value) -> list:
    need(isinstance(value, list) and value and len(set(map(repr, value))) == len(value) and
         all(type(v) is int and 0 <= v <= 6 for v in value),  # pylint: disable=unidiomatic-typecheck
         "windows are not a non-empty list of distinct days of the week")
    return value


def _days_to_fix(severity: int) -> int:
    return next(days for floor, days in BANDS if severity >= floor)


def _ranges(text: str) -> list:
    ranges = _json(text)
    need(isinstance(ranges, list) and 1 <= len(ranges) <= 10, "an advisory needs 1-10 ranges")
    keys = []
    for one in ranges:
        need(isinstance(one, dict) and set(one) == {"introduced", "fixed"} and
             all(one[n] is None or isinstance(one[n], str) for n in one), "a malformed range")
        low = None if one["introduced"] is None else _plain(one["introduced"])
        high = None if one["fixed"] is None else _plain(one["fixed"])
        need(low is None or high is None or low < high, "introduced is not older than fixed")
        keys.append((low, high))
    return keys


def from_stage_1(document: dict) -> dict:
    """Check a stage-1 export and give its state as stage-2 tables, or raise Unfit."""
    try:
        return _take_over(document)
    except (TypeError, ValueError, KeyError, AttributeError, IndexError, RecursionError,
            UnicodeError):
        raise Unfit("the state does not hold together") from None


def _take_over(document: dict) -> dict:  # pylint: disable=too-many-locals,too-many-branches,too-many-statements
    need(isinstance(document.get("checksum"), str) and
         re.fullmatch(r"[0-9a-f]{64}", document["checksum"], re.ASCII), "a malformed checksum")
    tables = document.get("tables")
    need(isinstance(tables, dict) and set(tables) == set(COLUMNS), "not the stage-1 tables")
    for table, width in COLUMNS.items():
        rows = tables[table]
        need(isinstance(rows, list) and all(
            isinstance(row, list) and len(row) == width and
            all(_cell_ok(cell, kind) for cell, kind in zip(row, KINDS[table]))
            for row in rows), f"malformed {table} rows")

    need([row[0] for row in tables["meta"]] == ["day"], "meta must hold the day alone")
    today = int(tables["meta"][0][1])
    if not tables["tokens"]:
        # A service that was never reset: day 0 and nothing else.
        need(today == 0 and all(not tables[t] for t in COLUMNS if t != "meta"),
             "a state without tokens must be blank")
        return _blank(tables)

    def past(text, what):
        need(int(text) <= today, f"{what} is after the highest accepted day")
        return int(text)

    # Callers and tokens.
    teams = [_ident(row[0], "team_id") for row in tables["teams"]]
    need(len(set(teams)) == len(teams), "team ids repeat")
    callers = {"feed", "scanner", "ops"} | {"team:" + t for t in teams}
    tokens = {}
    for token, caller, active in tables["tokens"]:
        need(token and token not in tokens, "a token is empty or repeats")
        need(caller in callers and active in (0, 1), "a token names no caller")
        tokens[token] = (caller, active)
    for table in ("scans", "changes", "grants", "closed_exposures"):
        need(len({row[0] for row in tables[table]}) == len(tables[table]),
             f"{table} numbers repeat")
    grants, last_grant = set(), {}
    for seq, caller, token, day in sorted(tables["grants"]):
        need(tokens.get(token, (None,))[0] == caller and caller in callers,
             "a grant names a token its caller never held")
        need((caller, token) not in grants, "a token is granted twice")
        grants.add((caller, token))
        last_grant[caller] = token
        past(day, "a grant")
    for caller in callers:
        held = [t for t, (c, _) in tokens.items() if c == caller]
        first = [t for t in held if (caller, t) not in grants]
        active = [t for t in held if tokens[t][1] == 1]
        need(len(first) == 1 and len(active) == 1, f"{caller} has no single token history")
        need(active[0] == last_grant.get(caller, first[0]), f"{caller}'s token is not its latest")

    # Deployments and their changes.
    deployments = {}
    for deployment_id, team_id, criticality, windows, last_scan in tables["deployments"]:
        _ident(deployment_id, "deployment_id")
        need(deployment_id not in deployments and team_id in teams, "a deployment is unknown")
        need(1 <= criticality <= 5, "criticality is out of range")
        deployments[deployment_id] = (team_id, criticality, _windows(_json(windows)),
                                      None if last_scan is None else past(last_scan, "a scan"))
    latest_change: dict[tuple, tuple] = {}
    for seq, deployment_id, day, criticality, windows in sorted(tables["changes"]):
        need(deployment_id in deployments, "a change names an unknown deployment")
        need(criticality is not None or windows is not None, "an empty change")
        past(day, "a change")
        if criticality is not None:
            need(1 <= criticality <= 5, "criticality is out of range")
            latest_change[(deployment_id, "criticality")] = criticality
        if windows is not None:
            latest_change[(deployment_id, "windows")] = _windows(_json(windows))
    for deployment_id, (_team, criticality, windows, _scan) in deployments.items():
        need(latest_change.get((deployment_id, "criticality"), criticality) == criticality and
             latest_change.get((deployment_id, "windows"), windows) == windows,
             f"{deployment_id} differs from its latest change")

    # Releases.
    released: dict[str, dict] = {}
    release_rows = []
    for package, version, day, major, minor, patch in tables["releases"]:
        at = _plain(version)
        _package(package)
        need(at == (major, minor, patch), "a release's numbers differ from its version")
        need(version not in released.setdefault(package, {}), "a release repeats")
        released[package][version] = at
        release_rows.append(["plain", package, version,
                             json.dumps(at, separators=(",", ":")), str(past(day, "a release"))])

    # Advisories.
    advisories = {}
    for advisory_id, package, ranges, severity, likelihood, published, exploited in \
            tables["advisories"]:
        _ident(advisory_id, "advisory_id")
        _package(package)
        need(advisory_id not in advisories, "an advisory repeats")
        need(0 <= severity <= 100 and 0 <= likelihood <= 1000, "an advisory is out of range")
        published = past(published, "an advisory")
        need(exploited is None or published <= past(exploited, "an exploit"),
             "an advisory is exploited before it is published")
        advisories[advisory_id] = (package, _ranges(ranges), severity)

    # What runs, and the scans that said so.
    running: dict[str, dict] = {d: {} for d in deployments}
    for deployment_id, package, version in tables["running"]:
        need(deployment_id in deployments, "a deployment that runs something is unknown")
        need(version in released.get(package, {}), "a deployment runs an unreleased version")
        need(package not in running[deployment_id], "a deployment runs a package twice")
        running[deployment_id][package] = version
    last_scan: dict[str, tuple] = {}
    scan_rows = []
    for seq, deployment_id, day, packages in sorted(tables["scans"]):
        need(deployment_id in deployments, "a scan names an unknown deployment")
        listed = _json(packages)
        need(isinstance(listed, list) and all(
            _record(p, {"package", "version"}) and
            p["version"] in released.get(p["package"], {}) for p in listed),
            "a scan lists an unreleased version")
        need(len({p["package"] for p in listed}) == len(listed), "a scan lists a package twice")
        last_scan[deployment_id] = (past(day, "a scan"), {p["package"]: p["version"]
                                                          for p in listed})
        scan_rows.append([seq, deployment_id, day, canonical(
            [{"ecosystem": "plain", **p} for p in listed])])
    for deployment_id, (_team, _crit, _windows_, scanned) in deployments.items():
        if scanned is None:
            need(deployment_id not in last_scan and not running[deployment_id],
                 f"{deployment_id} runs something no scan reported")
        else:
            need(last_scan.get(deployment_id, (None, None)) ==
                 (scanned, running[deployment_id]),
                 f"{deployment_id} does not run what its latest scan reported")

    # Exposures: exactly rule 2, with fix-by days from the severity bands.
    expected = _rule_2(running, released, advisories)
    seen = set()
    exposure_rows = []
    for deployment_id, advisory_id, package, version, opened, fix_by in tables["exposures"]:
        need(expected.get((deployment_id, advisory_id)) == (package, version),
             "an open exposure is not one rule 2 gives")
        need((deployment_id, advisory_id) not in seen, "an exposure repeats")
        seen.add((deployment_id, advisory_id))
        need(int(fix_by) == past(opened, "an exposure") +
             _days_to_fix(advisories[advisory_id][2]), "a fix-by day is off its band")
        exposure_rows.append([deployment_id, advisory_id, "plain", package, version, opened,
                              fix_by])
    need(len(seen) == len(expected), "an exposure rule 2 gives is missing")
    closed_rows = []
    for seq, deployment_id, advisory_id, package, version, opened, fix_by, closed in \
            tables["closed_exposures"]:
        need(deployment_id in deployments and advisory_id in advisories and
             advisories[advisory_id][0] == package and
             version in released.get(package, {}), "a closed exposure refers to nothing")
        need(int(fix_by) == int(opened) + _days_to_fix(advisories[advisory_id][2]) and
             int(opened) <= past(closed, "a closed exposure"), "a closed exposure is off")
        closed_rows.append([seq, deployment_id, advisory_id, "plain", package, version,
                            opened, fix_by, closed])

    # Plans.
    plan_rows = []
    for day, slots, upgrades in tables["plans"]:
        past(day, "a plan")
        listed = _json(upgrades)
        need(0 <= slots <= 1000 and isinstance(listed, list) and len(listed) <= slots,
             "a plan is out of range")
        for one in listed:
            need(_record(one, {"deployment_id", "package", "version"})
                 and one["deployment_id"] in deployments and
                 one["version"] in released.get(one["package"], {}), "a plan upgrade is off")
        plan_rows.append([day, slots, json.dumps(
            [{"deployment_id": u["deployment_id"], "ecosystem": "plain",
              "package": u["package"], "version": u["version"]} for u in listed])])
    need(len({row[0] for row in plan_rows}) == len(plan_rows), "two plans for one day")

    _check_responses(tables, callers, deployments, today)

    return {
        "meta": [list(row) for row in tables["meta"]],
        "tokens": [list(row) for row in tables["tokens"]],
        "teams": [list(row) for row in tables["teams"]],
        "deployments": [list(row) for row in tables["deployments"]],
        "running": [[d, "plain", p, v] for d, packages in running.items()
                    for p, v in packages.items()],
        "scans": scan_rows,
        "changes": [list(row) for row in tables["changes"]],
        "grants": [list(row) for row in tables["grants"]],
        "releases": release_rows, "yanks": [], "freezes": [],
        "advisories": [[row[0], "plain", *row[1:]] for row in tables["advisories"]],
        "exposures": exposure_rows, "closed_exposures": closed_rows, "plans": plan_rows,
        "responses": [list(row) for row in tables["responses"]],
    }


def _blank(tables: dict) -> dict:
    blank = {t: [] for t in ("tokens", "teams", "deployments", "running", "scans", "changes",
                             "grants", "releases", "yanks", "freezes", "advisories",
                             "exposures", "closed_exposures", "plans", "responses")}
    blank["meta"] = [list(row) for row in tables["meta"]]
    return blank


def _record(value, names: set) -> bool:
    """A JSON object with exactly `names`, each a string."""
    return isinstance(value, dict) and set(value) == names and \
        all(isinstance(value[n], str) for n in names)


def _rule_2(running: dict, released: dict, advisories: dict) -> dict:
    """(deployment, advisory) -> (package, version) for every exposure rule 2 gives. Each
    package's ranges become one bitmask per release in a single sweep, so the work grows with
    the releases, the ranges and the exposures, never with their product."""
    order = {p: sorted(keys.values()) for p, keys in released.items()}
    listed: dict[str, list] = {}
    for advisory_id, (package, ranges, _severity) in sorted(advisories.items()):
        listed.setdefault(package, []).append((advisory_id, ranges))
    masks: dict[str, list] = {}
    for package, keys in order.items():
        names = [a for a, _ in listed.get(package, [])]
        toggles = [0] * (len(keys) + 1)
        for bit, (_advisory, ranges) in enumerate(listed.get(package, [])):
            events = []
            for low, high in ranges:
                start = 0 if low is None else bisect_left(keys, low)
                stop = len(keys) if high is None else bisect_left(keys, high)
                if start < stop:
                    events += [(start, 1), (stop, -1)]
            depth, covered = 0, False           # overlapping ranges toggle their union once
            for index, step in sorted(events):
                depth += step
                if (depth > 0) != covered:
                    covered = depth > 0
                    toggles[index] ^= 1 << bit
        current, rows = 0, []
        for i in range(len(keys)):
            current ^= toggles[i]
            rows.append(current)
        masks[package] = (rows, names)
    found = {}
    for deployment_id, packages in running.items():
        for package, version in packages.items():
            rows, names = masks[package]
            mask = rows[bisect_left(order[package], released[package][version])]
            while mask:
                low = mask & -mask
                found[(deployment_id, names[low.bit_length() - 1])] = (package, version)
                mask ^= low
    return found


def _ledger(tables: dict) -> dict:
    """Every durable event a stage-1 success leaves, keyed as its response describes it."""
    events: dict[tuple, int] = {}

    def add(*key):
        events[key] = events.get(key, 0) + 1
    for package, version, day, *_numbers in tables["releases"]:
        add("releases", package, version, int(day))
    for advisory_id, package, ranges, severity, likelihood, published, exploited in \
            tables["advisories"]:
        add("advisories", canonical({
            "advisory_id": advisory_id, "package": package, "ranges": _json(ranges),
            "severity": severity, "likelihood": likelihood, "published_day": int(published),
            "exploited_day": None}))
        if exploited is not None:
            add("exploited", canonical({
                "advisory_id": advisory_id, "package": package, "ranges": _json(ranges),
                "severity": severity, "likelihood": likelihood,
                "published_day": int(published), "exploited_day": int(exploited)}))
    for _seq, deployment_id, day, packages in tables["scans"]:
        add("scans", deployment_id, int(day), canonical(_json(packages)))
    for _seq, deployment_id, day, criticality, windows in tables["changes"]:
        add("changes", deployment_id, int(day), canonical(criticality),
            None if windows is None else canonical(_json(windows)))
    for _seq, caller, token, day in tables["grants"]:
        add("tokens", caller, token, int(day))
    for day, slots, upgrades in tables["plans"]:
        add("plans", int(day), canonical(slots), canonical(_json(upgrades)))
    return events


def same(got, want) -> bool:
    """Equal as JSON values: types count, so true is not 1 and 1.0 is not 1."""
    return canonical(got) == canonical(want)


def _event(kind: str, ident, request: dict, record: dict, deployments: dict) -> tuple:  # pylint: disable=too-many-return-statements
    """The durable event a success claims, after checking its answer is exactly what stage 1
    answers to its request. Raises Unfit otherwise."""
    day = request["day"]
    if kind == "releases":
        need(same(record, {"package": request.get("package"), "version": request.get("version"),
                           "day": day}), "a release answer differs from its request")
        return ("releases", request["package"], request["version"], day)
    if kind == "advisories":
        want = {f: request.get(f) for f in ("advisory_id", "package", "ranges", "severity",
                                            "likelihood")}
        need(same(record, {**want, "published_day": day, "exploited_day": None}),
             "an advisory answer differs from its request")
        return ("advisories", canonical(record))
    if kind == "exploited":
        need(record.get("advisory_id") == ident and same(record.get("exploited_day"), day),
             "an exploit answer differs from its request")
        return ("exploited", canonical(record))
    if kind in ("scans", "changes"):
        packages = record.get("packages")
        need(set(record) == {"deployment_id", "team_id", "criticality", "windows", "packages",
                             "last_scan_day"} and record["deployment_id"] == ident and
             record["team_id"] == deployments[ident][0] and
             type(record["criticality"]) is int and 1 <= record["criticality"] <= 5 and  # pylint: disable=unidiomatic-typecheck
             _windows(record["windows"]) and isinstance(packages, list) and
             all(_record(p, {"package", "version"}) for p in packages) and
             [p["package"] for p in packages] == sorted(p["package"] for p in packages),
             "a deployment answer is malformed")
        if kind == "scans":
            listed = request.get("packages")
            need(isinstance(listed, list) and same(record["last_scan_day"], day) and
                 same(packages, sorted(listed, key=lambda p: p["package"])),
                 "a scan answer differs from its request")
            return ("scans", ident, day, canonical(listed))
        need(record["last_scan_day"] is None or type(record["last_scan_day"]) is int and  # pylint: disable=unidiomatic-typecheck
             record["last_scan_day"] <= day, "a change answer has a later scan")
        need(all(same(record[f], request[f]) for f in ("criticality", "windows")
                 if f in request), "a change answer differs from its request")
        windows = request.get("windows")
        return ("changes", ident, day, canonical(request.get("criticality")),
                None if windows is None else canonical(windows))
    if kind == "tokens":
        named = {k: request[k] for k in ("team_id", "role") if k in request}
        need(len(named) == 1 and same(record, {**named, "day": day}),
             "a token answer differs from its request")
        caller = "team:" + named["team_id"] if "team_id" in named else named["role"]
        return ("tokens", caller, request.get("token"), day)
    need(set(record) == {"day", "slots", "upgrades"} and same(record["day"], day) and
         same(record["slots"], request.get("slots")), "a plan answer differs from its request")
    return ("plans", day, canonical(request.get("slots")), canonical(record["upgrades"]))


def _check_responses(tables, callers, deployments, today) -> None:  # pylint: disable=too-many-locals
    """Every completed response is one the stage-1 API could have given and replays as it
    was. Each success answers its own request and accounts for exactly one durable event,
    and every event has its success; the latest success is the highest accepted day."""
    events = _ledger(tables)
    seen_deployments: list = []
    advisory_ids = {row[0] for row in tables["advisories"]}
    highest, seen = 0, set()
    for caller, key, path, body, status, response in tables["responses"]:
        need(caller in callers and 1 <= len(key) <= 200 and (caller, key) not in seen,
             "a completed response is not keyed to a caller")
        seen.add((caller, key))
        parts = [unquote(p) for p in path.split("/")[1:]] if path.startswith("/") else []
        ident = None
        if len(parts) == 1 and parts[0] in ("tokens", "releases", "advisories", "plans"):
            kind = parts[0]
        elif len(parts) == 3 and parts[0] == "advisories" and parts[2] == "exploited":
            need(parts[1] in advisory_ids, "a response names an unknown advisory")
            kind, ident = "exploited", parts[1]
        elif len(parts) == 3 and parts[0] == "deployments" and parts[2] in ("scans", "changes"):
            need(parts[1] in deployments, "a response names an unknown deployment")
            kind, ident = parts[2], parts[1]
        else:
            raise Unfit("a completed response has no stage-1 path")
        need(caller == ROLE[kind], "a completed response was made by a caller its route refuses")
        request = _json(body)
        need(isinstance(request, dict) and canonical(request) == body and
             type(request.get("day")) is int and request["day"] >= 0,  # pylint: disable=unidiomatic-typecheck
             "a completed request is not a canonical body with a day")
        answer = _json(response)
        want, name = SUCCESS[kind]
        if status == want:
            need(isinstance(answer, dict) and set(answer) == {name} and
                 isinstance(answer[name], dict), "a success answers with the wrong record")
            need(request["day"] <= today, "a success is after the highest accepted day")
            highest = max(highest, request["day"])
            event = _event(kind, ident, request, answer[name], deployments)
            need(events.get(event, 0) > 0, f"a {kind} success has no matching record")
            events[event] -= 1
            if kind in ("scans", "changes"):
                seen_deployments.append((kind, event, answer[name]))
        else:
            error = answer.get("error") if isinstance(answer, dict) else None
            need(isinstance(answer, dict) and set(answer) == {"error"} and
                 _record(error, {"code", "message"}) and
                 REFUSALS.get(error["code"]) == status, "a refusal is not one stage 1 gives")
    need(highest == today, "the highest accepted day is not the latest success")
    need(not any(events.values()), "a record has no completed response")
    _check_history(tables, deployments, seen_deployments)


def _check_history(tables, deployments, seen) -> None:  # pylint: disable=too-many-locals
    """Each cached scan or change answer shows the deployment's criticality and windows as
    they stood when it was given. A field takes its reset value (unknown, unless no change
    ever set it, when it is the stored one) and then each value the changes set, in order.
    A change's answer follows its own change exactly; a scan's answer on day D follows every
    change before D and any of the changes on D, since same-day order is not recorded. All
    answers before a field's first change show one and the same reset value."""
    for table in ("scans", "changes"):
        days = [int(row[2]) for row in sorted(tables[table])]
        need(days == sorted(days), f"{table} are out of day order")
    line: dict[tuple, list] = {}
    for seq, deployment_id, day, criticality, windows in sorted(tables["changes"]):
        if criticality is not None:
            line.setdefault((deployment_id, "criticality"), []).append(
                (seq, int(day), criticality))
        if windows is not None:
            line.setdefault((deployment_id, "windows"), []).append((seq, int(day),
                                                                    _json(windows)))
    change_seqs: dict[tuple, list] = {}
    for seq, deployment_id, day, criticality, windows in tables["changes"]:
        change_seqs.setdefault((deployment_id, int(day), canonical(criticality),
                                None if windows is None else canonical(_json(windows))),
                               []).append(seq)
    scans: dict[str, list] = {}
    for _seq, deployment_id, day, packages in sorted(tables["scans"]):
        listed = _json(packages)
        scans.setdefault(deployment_id, []).append((int(day), {
            "packages": sorted(listed, key=lambda p: p["package"]), "last_scan_day": int(day)}))
    reset: dict[tuple, object] = {}
    for kind, event, record in seen:
        deployment_id, day = event[1], event[2]
        if kind == "changes":
            # What it ran: after every scan before the change's day and any of that day's.
            history = scans.get(deployment_id, [])
            low = sum(1 for d, _ in history if d < day)
            states = [history[k - 1][1] if k else {"packages": [], "last_scan_day": None}
                      for k in range(low, sum(1 for d, _ in history if d <= day) + 1)]
            need(any(same({f: record[f] for f in ("packages", "last_scan_day")}, state)
                     for state in states),
                 f"a cached change answer shows {deployment_id} running what no scan reported")
        for field in ("criticality", "windows"):
            steps = line.get((deployment_id, field), [])
            if kind == "changes":
                options = {sum(1 for s, _, _ in steps if s <= seq)
                           for seq in change_seqs[event[1:]]}
            else:
                low = sum(1 for _, d, _ in steps if d < day)
                options = set(range(low, sum(1 for _, d, _ in steps if d <= day) + 1))
            if any(same(record[field], steps[k - 1][2]) for k in options if k):
                continue
            need(0 in options, f"a cached answer shows {deployment_id}'s {field} as no "
                               "change had set it")
            first = reset.setdefault((deployment_id, field), record[field])
            need(same(first, record[field]),
                 f"cached answers disagree on {deployment_id}'s first {field}")
    for deployment_id, (_team, criticality, windows, _scan) in deployments.items():
        for field, stored in (("criticality", criticality), ("windows", windows)):
            if not line.get((deployment_id, field)) and (deployment_id, field) in reset:
                need(same(reset[(deployment_id, field)], stored),
                     f"a cached answer shows {deployment_id}'s unchanged {field} otherwise")
