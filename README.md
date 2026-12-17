# Exposure

Exposure tracks the software a fleet runs, matches it against published advisories, and produces daily patch plans within a maintenance budget. This repository holds the four stages built by the **Exposure Live** factory in BAND Desktop for the Starfield x BAND Dark Factory Hackathon.

## Team and build

- **Team:** BugEaters
- **Member:** Varun Chaudhary (sole member and operator; sent one dispatch per stage and wrote no code under `stage-N/`)
- **Track:** `exposure`
- **Factory:** Exposure Live, four BAND Desktop seats: Live Planner, Live Builder, Live Platform, Live Checker ([mandates](mandates/), [factory](FACTORY.md))
- **Completed stages:** 1, 2, 3 and 4. The official isolated harness passes all four in a row (8/8, 12/12, 6/6, 6/6) at `ebdb433`.
- **Demo:** Stage 4

| Stage | Folder and run instructions | What it delivers |
| --- | --- | --- |
| 1 | [stage-1/RUN.md](stage-1/RUN.md) | Teams, deployments, releases and advisories. Exposures computed from version ranges, daily patch plans within a maintenance budget, idempotent requests, state kept across restarts, and signed export/import between containers of the same image. |
| 2 | [stage-2/RUN.md](stage-2/RUN.md) | Package ecosystems, shared maintenance slots, yanked releases and freezes. An operations dashboard at `/dashboard`. Takes over a Stage 1 export. |
| 3 | [stage-3/RUN.md](stage-3/RUN.md) | Package dependencies (`requires`, `via`), dependency-aware patch plans and `as_of` reads of the fleet on a past day. Takes over a Stage 2 export. |
| 4 | [stage-4/RUN.md](stage-4/RUN.md) | Advisory amendments and withdrawals, late scans, `known` reads (what the service knew as of a day), and accepted risk with expiry. Takes over a Stage 3 export. |

Each stage folder is a complete, self-contained service with its own Dockerfile and source. Every stage builds and runs the same way:

```sh
docker build -t exposure-stage-4 -f stage-4/Dockerfile stage-4
docker run --rm -p 8080:8080 -e PORT=8080 exposure-stage-4
```

The RUN.md files prefix commands with `DOCKER_CONTEXT=colima-factory`. That is the name of the Docker context on the build machine. On any other machine, leave that prefix out.

## Evidence

- [Factory setup and results](FACTORY.md)
- [Seat mandates](mandates/)
- [BAND room export](room.json): the full, unedited session for all four stages
- [Harness-reported model usage](usage.json) for the Claude Code and Codex seats. OpenCode usage is reported in [FACTORY.md](FACTORY.md#measured-time-and-spend).
