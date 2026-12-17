# Exposure Live factory

The factory uses four BAND Desktop coding-agent seats. A planner routes work. Two implementers own separate files: one owns the product source, the other owns packaging and startup. An independent reviewer checks the exact integrated commit. The two implementers work in parallel and coordinate the startup interface and their Git commit turns through the room. The reviewer combines spec coverage and isolated release verification in one seat.

| Seat | Harness, model, effort | Owns |
| --- | --- | --- |
| [Live Planner](mandates/live-planner.md) | Codex, `gpt-6.2-sol`, medium | Acceptance checklist, assignments, routing, final report |
| [Live Builder](mandates/live-builder.md) | Claude Code, `claude-opus-5-5`, high | Product behavior: domain source and dependencies |
| [Live Platform](mandates/live-platform.md) | OpenCode, `xai/grok-4.7`, low | Dockerfile, startup, storage boundary, RUN.md, cross-image takeover |
| [Live Checker](mandates/live-checker.md) | OpenCode, `deepseek/deepseek-flash`, low | Independent review of the exact commit and the official isolated check |

## Reproduce the factory

1. Create four seats in BAND Desktop. Paste each [mandate](mandates/) into the seat's **Instructions** and set the runtime and model from the table. Point every seat at one shared Git checkout. Give the checker access to Docker for isolated container checks.
2. Disable the operator's personal plugins, hooks, skills, MCP servers and global instruction files for the shared checkout. Use local, uncommitted runtime settings, so each seat loads only its mandate and the tools BAND supplies.
3. Create a team and a fresh room with the four seats, blank team guidelines and empty saved memory. If the seats have never exchanged messages, run a routing-only reciprocal mention test in a throwaway room.
4. Send the planner one dispatch per stage. It names the specification file, the stage folder, the frozen base commit, the check command and the evidence expected back. That is the only message the operator types. The four dispatches used here are the four `Varun Chaudhary` messages in [room.json](room.json).

Nothing in the mandates names this problem. They describe roles, handoffs, ownership and refusal rules, so the same four files can be pointed at a different specification.

## Design choices and their reasons

- **Four seats, not six.** The rehearsal factory had six seats plus a watchdog: a second builder, a debugger and a separate gatekeeper. Fewer seats mean fewer handoffs to route and no idle standby seats. The debugger's diagnosis became part of the checker's failure report (reproduction, expected, observed, owning lane), and release verification moved into the checker.
- **Ownership by files, not by stage.** Builder and Platform own disjoint files from the start of every stage. This let packaging, startup and cross-image takeover proceed alongside the domain work, and it gave every review finding a single owner.
- **The full specification goes in every handoff.** The planner pastes the complete current spec, plus the earlier specs it inherits, as numbered direct messages (6 parts in Stage 1, up to 18 in Stage 4). No seat works from a summary, and the room shows what each seat was told.
- **One serialized Git index and one serialized check slot.** The planner grants these slots explicitly. Every seat commits under its own author name and email, set per commit, so the history attributes each change to its seat.
- **Freeze accepted stages.** Once a stage is accepted, its folder is never touched again. Each new stage starts by copying the previous accepted folder. The checker verifies that earlier folders are byte-identical to the frozen base before it accepts.
- **The checker tests beyond the shipped checks.** The official suite covers only part of the written requirements. The checker writes its own API, migration, cross-image and scale checks against the spec, and reports which requirements remain uncovered.
- **Model per role.** The most capable model is on the largest code surface (Builder). Cheaper, faster models sit on bounded tasks (packaging, review). Codex handles planning and routing.

## How the factory catches bad work

Every stage ended with an independent verdict on an exact commit hash. Three of the four stages were rejected or held at least once, and each fix came back through the room to the owning seat:

| Stage | Rejected commit | Finding (checker) | Fix commit | Outcome |
| --- | --- | --- | --- | --- |
| 1 | `ff120f0` | Import accepted a snapshot whose top-level `version` was `true` or `1.0` instead of the integer | `a37017a` (Builder) | Accepted on recheck |
| 2 | `e38ba80` | Legacy import accepted malformed day strings (`"01"`, `"+1"`, `" 1"`), and replayed a cached success payload altered to an impossible value | `d814197` (Builder) | Rejected again: defect 3 remained |
| 2 | `d814197` | Cached deployment answers did not have to match a possible deployment history (criticality, windows) | `d969035` (Builder) | Accepted |
| 3 | `274fa1b` | The checker first accepted it. The planner asked for imports with tampered cached payloads, which found 7 inconsistencies accepted on Stage 2 import, e.g. a cached `/plans` answer changed to an impossible upgrade `999.999.999` imported with 204. The planner held acceptance | `816ffa4`, `a41ec00` (Platform) | Accepted on recheck |
| 4 | — | No product defects. The checker corrected six of its own script expectations against the spec before giving its verdict | — | Accepted first time at `ebdb433` |

The planner also caught problems before review. In Stage 1 its preflight found that a fixed 64 MiB body limit could reject a valid import (fixed by Platform in `0c93b13`), and that patch planning scored every release against every exposure, which could take too long at the spec's maximum volume (fixed by Builder in `b115fd2`). The Stage 3 hold shows the value of a second reviewer's eye: the planner's tampered-payload request came from the same class of defect the checker had found in Stage 2.

Verification reports are kept beside the official harness outputs in the build workspace. The Stage 4 report records the commit, the preflight (clean tree, frozen stages identical, 54/54 official inputs matching their checksums, seat-specific authors, no symlinks or nested repositories), the official isolated result, four independent suites and the remaining limits.

## Stage results

| Stage | Dispatch → accepted (IST) | Active time | Accepted commit | Official isolated check |
| --- | --- | --- | --- | --- |
| 1 | 15 Dec 00:23 → 01:43 | 1 h 20 m | `a37017a` | Stage 1: 8/8 |
| 2 | 15 Dec 16:15 → 17:06 | 51 m | `d969035` | Stages 1–2: 8/8, 12/12 |
| 3 | 17 Dec 16:01 → 16:52 | 51 m | `a41ec00` | Stages 1–3: 8/8, 12/12, 6/6 |
| 4 | 17 Dec 21:05 → 21:48 | 43 m | `ebdb433` | Stages 1–4: 8/8, 12/12, 6/6, 6/6 (highest contiguous 4, claimed 4) |

Measured from the room log, active build time was about **3 h 45 m** across the four stages. Delivery time as the guide defines it, from a seat's first to last message in the room, is longer: 14 Dec 19:53 to 17 Dec 21:48 IST. It includes the operator's pauses between stages: about 15 hours before Stage 2, 47 hours before Stage 3 and 4 hours before Stage 4.

## Measured time and spend

All token figures are measured, from the harness and from the local OpenCode database.

| Seat | Model | Input | Cache read | Output (+ reasoning) | Spend |
| --- | --- | --- | --- | --- | --- |
| Live Builder | `claude-opus-5-5` | 790 (+2.34 M cache write) | 87.3 M | 459,730 | Claude subscription; no per-run dollar figure |
| Live Planner | `gpt-6.2-sol` | 1.46 M | 168.9 M | 98,916 | ChatGPT/Codex subscription; no per-run dollar figure |
| Live Platform | `xai/grok-4.7` (6 sessions) | 1.23 M | 29.9 M | 90,333 (+80,221) | **$18.45** measured by OpenCode |
| Live Checker | `deepseek/deepseek-flash` (5 sessions) | 0.60 M | 69.4 M | 235,628 (+218,573) | **$0.57** measured by OpenCode |

[usage.json](usage.json) holds the two Claude Code and Codex seat sessions. The operator's own Claude Code and Codex sessions on the same machine (setup, monitoring, video editing, submission prep) were left out with `--exclude`. The OpenCode seats are not read by `harness usage`. Their figures come from OpenCode's session records for the result checkout: 11 sessions in total, all `variant: low`. Metered API spend for the run was **$19.02**.

## What failed and how it was recovered

- **Seat runtime restarts (Stages 1 and 3).** BAND restarted the Builder's runtime mid-stage twice. Each time the planner noticed the reconnect, re-sent the remaining scope and confirmed which slots the Builder still held. The Builder resumed from the source already on disk and committed (`b115fd2`, `1dea785`).
- **Planner usage limit.** The planner's Codex account reached its usage limit. The error is recorded in the room after Stage 3 was accepted, so no stage work was lost. Outside the room, the operator moved the planner seat to a second Codex account before dispatching the next stage. A standby planner on a different provider would remove this dependency.
- **Infrastructure versus product failure (Stage 4).** The checker's first official run omitted the Docker context and failed at image build. It recorded this as infrastructure, not a product failure, and re-ran with the correct context. It then ran the operator's literal command a second time into a fresh output directory.

## What came from rehearsal and what changed

From rehearsal: per-file lane ownership, the serialized Git index, seat-specific commit authors, the independent reviewer with exact-hash verdicts, and the rule that every failure has a named next step.

Changed for the scored run:
- Six seats and a watchdog became four.
- Stage skipping and time-budget ladders were dropped, so every stage had to be accepted before the next opened.
- The debugger role became the checker's structured failure report.
- Mandates were rewritten to be problem-agnostic.
- Handoffs now carry the complete specification instead of a summary.
- The planner moved from OpenCode/DeepSeek to Codex.

## Known limits

- The official suite covers only part of the written requirements. The checker's independent suites cover the rest, as listed in its Stage 4 report.
- The scale check covers a typical load (60 deployments, 630 open exposures, concurrent reads), not the maximum allowed volume.
- Each `stage-N/RUN.md` prefixes its Docker commands with `DOCKER_CONTEXT=colima-factory`, the name of the Docker context on the machine the band ran on. Elsewhere, drop that prefix: `docker build -t exposure-stage-1 -f stage-1/Dockerfile stage-1` is the same build the harness runs. The stage folders were left as the band wrote them.
- Exports from earlier stages are verified for checksum syntax and internal consistency only. Their signatures can't be checked across images, because each image keeps its own signing key.
