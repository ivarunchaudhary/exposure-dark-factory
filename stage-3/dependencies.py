"""Exposure, stage 3: what releases require of each other on a deployment.

A release may list `requires`: other packages of its ecosystem, each with a range of their
versions. On a deployment, a package requires another when the release of the version the
deployment runs lists it; the requirement holds when the deployment runs the required
package inside the range. This module reads those lists and works out, for each package a
deployment runs, the top-level packages that bring it in (`via`).

    Requires(conn)                      a per-request cache of what each release requires
    via(conn, packages, requires=None)  {(ecosystem, package): [top-level names]}

Everything here is a pure read of the `releases` table.
"""
from __future__ import annotations

import json

import versions


def parse(text: str, ecosystem: str) -> list:
    """A stored `requires` list as [(package name, introduced key, fixed key)]."""
    found = []
    for one in json.loads(text):
        low, high = one["range"]["introduced"], one["range"]["fixed"]
        found.append((one["package"],
                      None if low is None else versions.key(ecosystem, low),
                      None if high is None else versions.key(ecosystem, high)))
    return found


def within(at: tuple, low, high) -> bool:
    """Whether version key `at` lies inside the range [low, high)."""
    return (low is None or low <= at) and (high is None or at < high)


class Requires:  # pylint: disable=too-few-public-methods
    """What the release of a running version requires, read once per release."""

    def __init__(self, conn):
        self.conn = conn
        self.cache: dict[tuple, list] = {}

    def of(self, ecosystem: str, package: str, version: str) -> list:
        """[(package name, introduced key, fixed key)] for the release `version` is the same
        version as; [] when it requires nothing (or, defensively, is not released)."""
        found = versions.identity(ecosystem, version)
        key = (ecosystem, package, found)
        if key not in self.cache:
            row = self.conn.execute(
                "SELECT requires FROM releases WHERE ecosystem = ? AND package = ? AND "
                "identity = ?", key).fetchone()
            self.cache[key] = parse(row[0], ecosystem) if row else []
        return self.cache[key]


def tops(running: dict, requires: Requires) -> dict:
    """For `running` ({(ecosystem, package): version as written}), each package's top-level
    packages that reach it by following requirements between running packages, as sorted
    names. A package no other running package requires is top-level and reaches itself."""
    edges = {}
    for (ecosystem, package), version in running.items():
        edges[(ecosystem, package)] = [
            (ecosystem, name) for name, _low, _high in requires.of(ecosystem, package, version)
            if (ecosystem, name) in running]
    required = {dep for found in edges.values() for dep in found}
    reached: dict[tuple, set] = {key: set() for key in running}
    for top in sorted(set(running) - required):
        seen, stack = set(), [top]
        while stack:
            key = stack.pop()
            if key in seen:
                continue
            seen.add(key)
            reached[key].add(top[1])
            stack.extend(edges[key])
    return {key: sorted(names) for key, names in reached.items()}


def via(conn, packages, requires: Requires | None = None) -> dict:
    """`packages` as [(ecosystem, package, version as written)] that one deployment runs:
    {(ecosystem, package): [names of the top-level packages that reach it]}."""
    return tops({(e, p): v for e, p, v in packages}, requires or Requires(conn))
