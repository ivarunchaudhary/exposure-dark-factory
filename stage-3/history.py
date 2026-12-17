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


def _day(value) -> int:
    return int(value)


def _settings(conn, deployment_id: str, day: int):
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
    return row[0], criticality, json.loads(windows)


def _scan(conn, deployment_id: str, day: int):
    rows = conn.execute(
        "SELECT day, packages FROM scans WHERE deployment_id = :id AND " + _le("day") +
        " ORDER BY seq",
        {"id": deployment_id, "day": str(day)}).fetchall()
    if not rows:
        return None, []
    return _day(rows[-1][0]), json.loads(rows[-1][1])


def deployment_at(conn, deployment_id: str, day: int):
    """Same shape as service.deployment_record, as of the end of `day`. None if absent."""
    settings = _settings(conn, deployment_id, day)
    if settings is None:
        return None
    team_id, criticality, windows = settings
    last, packages = _scan(conn, deployment_id, day)
    packages = sorted(packages, key=lambda item: (item.get("ecosystem", "plain"), item["package"]))
    return {"deployment_id": deployment_id, "team_id": team_id, "criticality": criticality,
            "windows": windows, "packages": packages, "last_scan_day": last}


def _running(packages: list) -> dict:
    found = {}
    for item in packages:
        found[(item.get("ecosystem", "plain"), item["package"])] = item["version"]
    return found


def _open_ids(conn, day: int) -> list:
    """(deployment_id, advisory_id, ecosystem, package, opened_day, fix_by, exploited)."""
    text = str(day)
    current = conn.execute(
        "SELECT e.deployment_id, e.advisory_id, e.ecosystem, e.package, e.opened_day, e.fix_by, "
        "a.exploited_day FROM exposures e JOIN advisories a ON a.advisory_id = e.advisory_id "
        "WHERE " + _le("e.opened_day"),
        {"day": text}).fetchall()
    closed = conn.execute(
        "SELECT c.deployment_id, c.advisory_id, c.ecosystem, c.package, c.opened_day, c.fix_by, "
        "a.exploited_day FROM closed_exposures c JOIN advisories a "
        "ON a.advisory_id = c.advisory_id WHERE " + _le("c.opened_day") +
        " AND (length(c.closed_day) > length(:day) OR "
        "(length(c.closed_day) = length(:day) AND c.closed_day > :day))",
        {"day": text}).fetchall()
    rows = []
    for deployment_id, advisory_id, ecosystem, package, opened, fix_by, exploited_day in \
            list(current) + list(closed):
        exploited = exploited_day is not None and (
            len(exploited_day) < len(text) or
            (len(exploited_day) == len(text) and exploited_day <= text))
        rows.append((deployment_id, advisory_id, ecosystem, package, _day(opened), _day(fix_by),
                     exploited))
    rows.sort(key=lambda row: (row[0], row[1]))
    return rows


def _via(conn, packages: list) -> dict:
    import dependencies
    triples = [(item.get("ecosystem", "plain"), item["package"], item["version"])
               for item in packages]
    return dependencies.via(conn, triples)


def exposures_at(conn, day: int, *, ecosystem=None, deployment_id=None, team_id=None,
                 after=None, limit: int = 100):
    """Open exposures at the end of `day`. Returns (rows, has_more).

    `after` is (deployment_id, advisory_id) or None. `limit` is the page size.
    """
    teams = {row[0]: row[1] for row in conn.execute(
        "SELECT deployment_id, team_id FROM deployments")}
    scans = {}
    vias = {}
    chosen = []
    for row in _open_ids(conn, day):
        dep, advisory, eco, package, opened, fix_by, exploited = row
        if ecosystem is not None and eco != ecosystem:
            continue
        if deployment_id is not None and dep != deployment_id:
            continue
        if team_id is not None and teams.get(dep) != team_id:
            continue
        if after is not None and (dep, advisory) <= tuple(after):
            continue
        if dep not in scans:
            scans[dep] = _running(_scan(conn, dep, day)[1])
            vias[dep] = _via(conn, _scan(conn, dep, day)[1])
        version = scans[dep].get((eco, package))
        if version is None:
            continue
        chosen.append({
            "deployment_id": dep, "advisory_id": advisory, "ecosystem": eco,
            "package": package, "version": version, "opened_day": opened, "fix_by": fix_by,
            "exploited": exploited, "overdue": day > fix_by,
            "via": vias[dep].get((eco, package), []),
        })
    return chosen[:limit], len(chosen) > limit


def summary_at(conn, day: int) -> dict:
    rows, _more = exposures_at(conn, day, limit=10 ** 9)
    crit = {}
    overdue = exploited = risk = 0
    for row in rows:
        if row["deployment_id"] not in crit:
            record = deployment_at(conn, row["deployment_id"], day)
            crit[row["deployment_id"]] = record["criticality"]
        severity = conn.execute(
            "SELECT severity FROM advisories WHERE advisory_id = ?",
            (row["advisory_id"],)).fetchone()[0]
        if row["overdue"]:
            overdue += 1
        if row["exploited"]:
            exploited += 1
        weight = crit[row["deployment_id"]] * severity
        if row["exploited"]:
            weight *= EXPLOITED
        if row["overdue"]:
            weight *= OVERDUE
        risk += weight
    return {"day": day, "open_exposures": len(rows), "overdue": overdue,
            "exploited_open": exploited, "risk": risk}
