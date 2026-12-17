"""Historical reads for Exposure Stage 3.

Pure reads. service.py validates as_of, in order limit, after, as_of, ecosystem, then a
deployment_id 404, and then calls these. State at the end of day D is rebuilt from scans,
changes, exposures, closed_exposures and advisories. via comes from dependencies.via.
"""
from __future__ import annotations

import json

EXPLOITED, OVERDUE = 10, 5


def _le(column: str, name: str = "day") -> str:
    return (f"(length({column}) < length(:{name}) OR "
            f"(length({column}) = length(:{name}) AND {column} <= :{name}))")


def _gt(column: str, name: str = "day") -> str:
    return (f"(length({column}) > length(:{name}) OR "
            f"(length({column}) = length(:{name}) AND {column} > :{name}))")


def _day(value) -> int:
    return int(value)


def _scan(conn, deployment_id: str, day: int):
    row = conn.execute(
        "SELECT day, packages FROM scans WHERE deployment_id = :id AND " + _le("day") +
        " ORDER BY seq DESC LIMIT 1",
        {"id": deployment_id, "day": str(day)}).fetchone()
    if row is None:
        return None, []
    return _day(row[0]), json.loads(row[1])


def _criticality(conn, deployment_id: str, day: int):
    row = conn.execute(
        "SELECT first_criticality FROM deployments WHERE deployment_id = ?",
        (deployment_id,)).fetchone()
    if row is None:
        return None
    criticality = row[0]
    for (new,) in conn.execute(
            "SELECT criticality FROM changes WHERE deployment_id = :id AND "
            "criticality IS NOT NULL AND " + _le("day") + " ORDER BY seq",
            {"id": deployment_id, "day": str(day)}):
        criticality = new
    return criticality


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
    last, packages = _scan(conn, deployment_id, day)
    packages = sorted(
        ({"ecosystem": item.get("ecosystem", "plain"), "package": item["package"],
          "version": item["version"]} for item in packages),
        key=lambda item: (item["ecosystem"], item["package"]))
    return {"deployment_id": deployment_id, "team_id": row[0], "criticality": criticality,
            "windows": json.loads(windows), "packages": packages, "last_scan_day": last}


def _via(conn, packages: list) -> dict:
    import dependencies
    triples = [(item.get("ecosystem", "plain"), item["package"], item["version"])
               for item in packages]
    return dependencies.via(conn, triples)


def _open_sql(where: str) -> str:
    current = (
        "SELECT e.deployment_id, e.advisory_id, e.ecosystem, e.package, e.opened_day, "
        "e.fix_by, a.exploited_day, a.severity, d.team_id "
        "FROM exposures e JOIN advisories a ON a.advisory_id = e.advisory_id "
        "JOIN deployments d ON d.deployment_id = e.deployment_id WHERE " + _le("e.opened_day"))
    closed = (
        "SELECT c.deployment_id, c.advisory_id, c.ecosystem, c.package, c.opened_day, "
        "c.fix_by, a.exploited_day, a.severity, d.team_id "
        "FROM closed_exposures c JOIN advisories a ON a.advisory_id = c.advisory_id "
        "JOIN deployments d ON d.deployment_id = c.deployment_id WHERE " + _le("c.opened_day") +
        " AND " + _gt("c.closed_day"))
    return f"SELECT * FROM ({current} UNION ALL {closed}) WHERE {where} " \
           "ORDER BY deployment_id, advisory_id"


def _filters(ecosystem, deployment_id, team_id, after) -> tuple:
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
    return " AND ".join(where), params


def _record(row, day: int, text: str, version: str, via: list) -> dict:
    exploited_day = row[6]
    exploited = exploited_day is not None and (
        len(exploited_day) < len(text) or (len(exploited_day) == len(text) and exploited_day <= text))
    fix_by = int(row[5])
    return {"deployment_id": row[0], "advisory_id": row[1], "ecosystem": row[2],
            "package": row[3], "version": version, "opened_day": int(row[4]), "fix_by": fix_by,
            "exploited": exploited, "overdue": day > fix_by, "via": via}


def exposures_at(conn, day: int, *, ecosystem=None, deployment_id=None, team_id=None,
                 after=None, limit: int = 100):
    """Open exposures at the end of `day`. Returns (rows, has_more).

    `after` is (deployment_id, advisory_id) or None. `limit` is the page size.
    The page is chosen before any scan or via work.
    """
    text = str(day)
    where, params = _filters(ecosystem, deployment_id, team_id, after)
    params["day"] = text
    fetched = conn.execute(
        _open_sql(where) + " LIMIT :limit", {**params, "limit": limit + 1}).fetchall()
    page, has_more = fetched[:limit], len(fetched) > limit
    scans, vias = {}, {}
    rows = []
    for row in page:
        dep = row[0]
        if dep not in scans:
            _last, packages = _scan(conn, dep, day)
            scans[dep] = {((item.get("ecosystem") or "plain"), item["package"]): item["version"]
                          for item in packages}
            vias[dep] = _via(conn, packages)
        version = scans[dep].get((row[2], row[3]))
        if version is None:
            continue
        rows.append(_record(row, day, text, version, vias[dep].get((row[2], row[3]), [])))
    return rows, has_more


def summary_at(conn, day: int) -> dict:
    """Counts and risk from open intervals. No via, one severity join, one criticality pass."""
    text = str(day)
    crit = {dep: first for dep, first in conn.execute(
        "SELECT deployment_id, first_criticality FROM deployments")}
    for dep, new in conn.execute(
            "SELECT deployment_id, criticality FROM changes WHERE criticality IS NOT NULL AND "
            + _le("day") + " ORDER BY seq", {"day": text}):
        crit[dep] = new
    count = overdue = exploited = risk = 0
    for dep, fix_by, exploited_day, severity in conn.execute(
            "SELECT deployment_id, fix_by, exploited_day, severity FROM ("
            "SELECT e.deployment_id, e.fix_by, a.exploited_day, a.severity "
            "FROM exposures e JOIN advisories a ON a.advisory_id = e.advisory_id "
            "WHERE " + _le("e.opened_day") +
            " UNION ALL "
            "SELECT c.deployment_id, c.fix_by, a.exploited_day, a.severity "
            "FROM closed_exposures c JOIN advisories a ON a.advisory_id = c.advisory_id "
            "WHERE " + _le("c.opened_day") + " AND " + _gt("c.closed_day") + ")",
            {"day": text}):
        count += 1
        late = day > int(fix_by)
        flagged = exploited_day is not None and (
            len(exploited_day) < len(text) or
            (len(exploited_day) == len(text) and exploited_day <= text))
        if late:
            overdue += 1
        if flagged:
            exploited += 1
        weight = crit[dep] * severity
        if flagged:
            weight *= EXPLOITED
        if late:
            weight *= OVERDUE
        risk += weight
    return {"day": day, "open_exposures": count, "overdue": overdue,
            "exploited_open": exploited, "risk": risk}
