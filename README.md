# RelayForge Exposure

RelayForge is a reusable four-seat software factory built with BAND and OpenCode. The factory builds the **Exposure** track for the Starfield Labs × BAND Dark Factory Hackathon.

Team: **RelayForge** (`@luyc26`), one human participant.

## What is in this repository

- `FACTORY.md` — factory architecture, setup, design trade-offs, failure recovery, and measured operating details.
- `mandates/` — generic, reusable instructions for every configured seat.
- `room.json` or `room-N.json` — the unchanged full BAND room export for the submitted run.
- `usage.json` — available model-usage evidence.
- `stage-N/` — a complete service for stage N, with its own `Dockerfile`, `RUN.md`, and source.
- `.github/workflows/verify.yml` — clean Linux verification using the official harness and isolated containers.

## Provenance

Stage implementation code is produced and committed by coding-agent seats collaborating in the recorded BAND room. Human-authored files are limited to factory documentation, generic mandates, and verification infrastructure. Git history is append-only: no squashing, rebasing, or amendment is used to manufacture a collaboration trail.

## Reproduce

Read `FACTORY.md` first. It explains the runtime, credentials boundary, shared-workspace setup, dispatch rules, and validation loop. No credentials are stored in this repository.

To verify a pushed revision, run the **Verify submission** GitHub Actions workflow and select a stage or `all`. The workflow checks out this repository and the official kickoff separately, installs Python 3.12 and the official harness, runs the offline gates, and runs the requested isolated-container checks.
