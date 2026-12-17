"""Historical reads for Exposure, stages 3 and 4.

Pure reads. service.py validates the query (limit, after, as_of, known, ecosystem, then a
deployment_id 404) and calls these. The state at the end of day D is rebuilt from the
scans, changes, amendments, acceptances, the open and closed exposure intervals and the
advisories; via comes from `dependencies.via`.

Stage 4 reads each day as it is known now, late scans included, and with `known` as the
service knew it at the end of an earlier day: only the requests it had accepted before the
first one dated after `known`. Every request but a scan carries a day at least the highest
accepted one, so for those "accepted by then" is "dated at most `known`", and everything
that shapes day D <= known was. A scan can be dated up to 14 days back, so each keeps
`noted`, the highest accepted day once it was accepted; a deployment with a scan dated at
most D but noted after `known` has its day D worked out again from the scans it had then
(`timeline.open_at`). An exploit flag keeps the day it was sent (`flagged_day`) beside the
day it reports (`exploited_day`).
"""
from __future__ import annotations

import json

import dependencies
import timeline

EXPLOITED, OVERDUE = 10, 5


def _le(column: str, name: str = "day") -> str:
    return (f"(length({column}) < length(:{name}) OR "
            f"(length({column}) = length(:{name}) AND {column} <= :{name}))")


def _gt(column: str, name: str = "day") -> str:
    return (f"(length({column}) > length(:{name}) OR "
            f"(length({column}) = length(:{name}) AND {column} > :{name}))")


def _lt(column: str, name: str = "day") -> str:
    return (f"(length({column}) < length(:{name}) OR "
            f"(length({column}) = length(:{name}) AND {column} < :{name}))")


def scan_at(conn, deployment_id: str, day: int, known=None):
    """(day, packages) of the deployment's last scan up to the end of `day`, by moment;
    (None, []) before its first."""
    params = {"id": deployment_id, "day": str(day)}
    where = _le("day")
    if known is not None:
        where += " AND " + _le("noted", "known")
        params["known"] = str(known)
    row = conn.execute(
        "SELECT day, packages FROM scans WHERE deployment_id = :id AND " + where +
        " ORDER BY length(day) DESC, day DESC, seq DESC LIMIT 1", params).fetchone()
    if row is None:
        return None, []
    return int(row[0]), json.loads(row[1])


def deployment_at(conn, deployment_id: str, day: int):
    """Same shape as service.deployment_record, as of the end of `day`. None if absent."""
    row = conn.execute(
        "SELECT team_id, first_criticality, first_windows FROM deployments "
        "WHERE deployment_id = ?", (deployment_id,)).fetchone()
    if row is None:
        return None
    criticality, windows = row[1], row[2]
    for new_crit, new_windows in conn.execute(
            "SELECT criticality, windows FROM changes WHERE deployment_id = :id AND "
            + _le("day") + " ORDER BY seq",
            {"id": deployment_id, "day": str(day)}):
        if new_crit is not None:
            criticality = new_crit
        if new_windows is not None:
            windows = new_windows
    last, packages = scan_at(conn, deployment_id, day)
    packages = sorted(
        ({"ecosystem": item.get("ecosystem", "plain"), "package": item["package"],
          "version": item["version"]} for item in packages),
        key=lambda item: (item["ecosystem"], item["package"]))
    return {"deployment_id": deployment_id, "team_id": row[0], "criticality": criticality,
            "windows": json.loads(windows), "packages": packages, "last_scan_day": last}


def severities(conn, day: int) -> dict:
    """{advisory_id: severity at the end of `day`}: the last amendment's, else as published."""
    found = dict(conn.execute("SELECT advisory_id, published_severity FROM advisories"))
    for advisory_id, severity in conn.execute(
            "SELECT advisory_id, severity FROM amendments WHERE " + _le("day") +
            " ORDER BY length(day), day, seq", {"day": str(day)}):
        found[advisory_id] = severity
    return found


def accepted_on(conn, day: int) -> dict:
    """{(deployment_id, advisory_id): the highest `until` of the acceptances covering day}."""
    found: dict = {}
    for d, a, until in conn.execute(
            "SELECT deployment_id, advisory_id, until_day FROM acceptances WHERE " +
            _le("from_day") + " AND NOT " + _lt("until_day"), {"day": str(day)}):
        found[(d, a)] = max(found.get((d, a), 0), int(until))
    return found


def _flags(conn, day: int, known) -> set:
    """Advisories exploited by the end of `day`, as known at the end of day `known`."""
    hit = set()
    for advisory_id, exploited, flagged in conn.execute(
            "SELECT advisory_id, exploited_day, flagged_day FROM advisories "
            "WHERE exploited_day IS NOT NULL"):
        if int(exploited) <= day and (known is None or int(flagged) <= known):
            hit.add(advisory_id)
    return hit


def _rewritten(conn, day: int, known) -> list:
    """Deployments whose day `day` a scan accepted after `known` has changed."""
    if known is None:
        return []
    return [row[0] for row in conn.execute(
        "SELECT DISTINCT deployment_id FROM scans WHERE " + _le("day") + " AND " +
        _gt("noted", "known") + " ORDER BY deployment_id",
        {"day": str(day), "known": str(known)})]


def _open_sql(where: str) -> str:
    current = (
        "SELECT e.deployment_id, e.advisory_id, e.ecosystem, e.package, e.opened_day, "
        "d.team_id FROM exposures e JOIN deployments d ON d.deployment_id = e.deployment_id "
        "WHERE " + _le("e.opened_day"))
    closed = (
        "SELECT c.deployment_id, c.advisory_id, c.ecosystem, c.package, c.opened_day, "
        "d.team_id FROM closed_exposures c "
        "JOIN deployments d ON d.deployment_id = c.deployment_id WHERE " +
        _le("c.opened_day") + " AND " + _gt("c.closed_day"))
    return f"SELECT * FROM ({current} UNION ALL {closed}) WHERE {where} " \
           "ORDER BY deployment_id, advisory_id"


def _filters(ecosystem, deployment_id, team_id, after, skip) -> tuple:
    where, params = ["1 = 1"], {}
    if ecosystem is not None:
        where.append("ecosystem = :ecosystem")
        params["ecosystem"] = ecosystem
    if deployment_id is not None:
        where.append("deployment_id = :deployment_id")
        params["deployment_id"] = deployment_id
    if team_id is not None:
        where.append("team_id = :team_id")
        params["team_id"] = team_id
    if after is not None:
        where.append("(deployment_id > :after_dep OR "
                     "(deployment_id = :after_dep AND advisory_id > :after_adv))")
        params["after_dep"], params["after_adv"] = after
    if skip:
        where.append("deployment_id NOT IN (SELECT value FROM json_each(:skip))")
        params["skip"] = json.dumps(skip)
    return " AND ".join(where), params


def _open_rows(conn, day: int, known, *, ecosystem=None, deployment_id=None, team_id=None,
               after=None, limit=None) -> list:
    """[(deployment_id, advisory_id, ecosystem, package, opened_day)] open at the end of
    `day` as known at the end of `known`, in order, at most `limit` (all when None)."""
    rewritten = _rewritten(conn, day, known)
    where, params = _filters(ecosystem, deployment_id, team_id, after, rewritten)
    params["day"] = str(day)
    sql = _open_sql(where)
    if limit is not None:
        sql += " LIMIT :limit"
        params["limit"] = limit
    rows = [(r[0], r[1], r[2], r[3], int(r[4])) for r in conn.execute(sql, params)]
    if rewritten:
        teams = dict(conn.execute("SELECT deployment_id, team_id FROM deployments"))
        cache: dict = {}
        for dep in rewritten:
            if (deployment_id is not None and dep != deployment_id) or \
                    (team_id is not None and teams.get(dep) != team_id):
                continue
            for advisory_id, eco, package, opened in timeline.open_at(conn, dep, day, known, cache):
                if ecosystem is not None and eco != ecosystem:
                    continue
                if after is not None and (dep, advisory_id) <= tuple(after):
                    continue
                rows.append((dep, advisory_id, eco, package, opened))
        rows.sort(key=lambda r: (r[0], r[1]))
        if limit is not None:
            rows = rows[:limit]
    return rows


def exposures_at(conn, day: int, *, known=None, ecosystem=None, deployment_id=None,
                 team_id=None, after=None, limit: int = 100):
    """Open exposures at the end of `day` (as known at the end of `known`). Returns (rows,
    has_more). `after` is (deployment_id, advisory_id) or None; `limit` the page size. The
    page is chosen before any scan or via work."""
    fetched = _open_rows(conn, day, known, ecosystem=ecosystem, deployment_id=deployment_id,
                         team_id=team_id, after=after, limit=limit + 1)
    page, has_more = fetched[:limit], len(fetched) > limit
    severity = severities(conn, day)
    accepted = accepted_on(conn, day)
    hit = _flags(conn, day, known)
    scans, vias = {}, {}
    rows = []
    for dep, advisory_id, eco, package, opened in page:
        if dep not in scans:
            _last, packages = scan_at(conn, dep, day, known)
            scans[dep] = {(item.get("ecosystem") or "plain", item["package"]): item["version"]
                          for item in packages}
            vias[dep] = dependencies.via(conn, [(item.get("ecosystem", "plain"),
                                                 item["package"], item["version"])
                                                for item in packages])
        version = scans[dep].get((eco, package))
        if version is None:
            continue
        fix_by = opened + timeline.days_to_fix(severity[advisory_id])
        until = accepted.get((dep, advisory_id))
        rows.append({"deployment_id": dep, "advisory_id": advisory_id, "ecosystem": eco,
                     "package": package, "version": version, "opened_day": opened,
                     "fix_by": fix_by, "exploited": advisory_id in hit,
                     "overdue": day > fix_by and until is None,
                     "via": vias[dep].get((eco, package), []), "accepted_until": until})
    return rows, has_more


def summary_at(conn, day: int, known=None) -> dict:
    """Counts and risk at the end of `day` (as known at the end of `known`): weights with
    the criticality and severity of that day; an accepted exposure weighs nothing."""
    text = str(day)
    crit = {dep: first for dep, first in conn.execute(
        "SELECT deployment_id, first_criticality FROM deployments")}
    for dep, new in conn.execute(
            "SELECT deployment_id, criticality FROM changes WHERE criticality IS NOT NULL AND "
            + _le("day") + " ORDER BY seq", {"day": text}):
        crit[dep] = new
    severity = severities(conn, day)
    accepted = accepted_on(conn, day)
    hit = _flags(conn, day, known)
    count = overdue = exploited = risk = 0
    for dep, advisory_id, _eco, _package, opened in _open_rows(conn, day, known):
        count += 1
        late = day > opened + timeline.days_to_fix(severity[advisory_id])
        flagged = advisory_id in hit
        if flagged:
            exploited += 1
        if (dep, advisory_id) in accepted:
            continue
        if late:
            overdue += 1
        weight = crit[dep] * severity[advisory_id]
        if flagged:
            weight *= EXPLOITED
        if late:
            weight *= OVERDUE
        risk += weight
    return {"day": day, "open_exposures": count, "overdue": overdue,
            "exploited_open": exploited, "risk": risk}
