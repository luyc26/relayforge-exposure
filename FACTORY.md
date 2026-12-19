# RelayForge factory

## Purpose

RelayForge is a reusable autonomous software factory, not a collection of challenge-specific prompts. Its mandates describe ownership, complete handoffs, independent review, evidence, and repair without naming any track-specific API or data model.

## Seats

| Seat | Harness | Model | Ownership |
|---|---|---|---|
| Delivery Manager | OpenCode | `deepseek-v4.1-flash-free` | Sequencing, roster, complete handoffs, integration decisions, final evidence |
| Systems Engineer | OpenCode | `deepseek-v4.1-flash-free` | Core implementation, correctness, persistence, concurrency, internal interfaces |
| Product Engineer | OpenCode | `deepseek-v4.1-flash-free` | User experience, presentation, responsiveness, and delegated optimization |
| Quality Engineer | OpenCode | `deepseek-v4.1-flash-free` | Independent requirement-coverage review, clean validation, evidenced acceptance or rejection |

All four seats currently use the OpenCode hosted free tier. The model and provider are declared in every mandate and can be replaced without changing the workflow. During development, model spend has been **USD 0** because only free endpoints have been used. Final-run usage and elapsed time are read from `usage.json`, the BAND activity record, and `room.json`; no unmeasured savings claim is made.

## Runtime and workspace

- Python 3.12 with `band-sdk[opencode]==6.0.1`.
- OpenCode 1.19.6 running as a local server on the build host.
- One shared absolute-path Git repository per run.
- One BAND room per submitted run, with every configured seat added before its first handoff.
- `factory/agent.py` loads a seat's generic mandate, model selection, shared directory, unattended approval policy, and activity reporting. `agent_config.yaml` holds credentials outside version control and outside the OpenCode-readable working directory.

A minimal launcher is invoked once per seat:

```sh
DF_RESULT=/absolute/path/to/result \
OPENCODE_BASE_URL=http://127.0.0.1:4096 \
python factory/agent.py delivery-manager
```

The other seat keys are `systems-engineer`, `product-engineer`, and `quality-engineer`. Each key maps to an independent BAND agent ID and API key in the uncommitted credentials file.

## Work protocol

1. The human dispatches the task and authorized requirements to the Delivery Manager.
2. The Delivery Manager confirms the roster and sends complete requirements, paths, scope, and evidence expectations to each engineering seat.
3. Engineering seats coordinate boundaries, implement coherent increments, run relevant checks, and post full committed revisions.
4. The Quality Engineer independently compares the claimed revision with the complete requirements, including behavior absent from visible checks, and runs validation.
5. An evidenced rejection returns to an implementation owner and is independently re-verified. Sound first-pass work is accepted without manufactured conflict.
6. The Delivery Manager reports the revision, actual checks, residual risks, elapsed time, and available usage evidence.

For a submitted run, the stage dispatch is the only human input. Future requirements remain unread until the current output is final; earlier outputs are frozen once a later assignment starts. There are no human approvals, debugging hints, or reruns inside a submitted stage run.

## Failure handling

- **Missing participant:** the coordinator adds the seat before retrying a handoff.
- **Incomplete handoff:** the coordinator resends the full requirements and absolute paths rather than a reference to another message.
- **Failed validation:** the quality seat reports concrete evidence, an engineering seat corrects it, and quality re-runs verification.
- **Blocked validation:** the band reports the blocker and partial evidence instead of claiming success.
- **Runtime or authentication failure:** the seat reconnects with its persistent identity; no second process shares the same agent ID.
- **Late requirement discovery:** work stops at the current frozen boundary rather than silently rewriting earlier outputs.

## Decisions and observed costs

- **SDK instead of the vendor CLI:** the available BAND CLI required newer glibc symbols than the build host provides. The official Python SDK avoids that operating-system dependency while retaining real BAND identities, rooms, messages, and activity logs.
- **OpenCode 1.19.6 with a fresh profile:** an initial OpenCode 2.x profile could not be opened by the compatible adapter version. A clean 1.19.6 profile started successfully; no database migration or fabricated transcript was attempted.
- **Free hosted open models:** these avoid local model downloads and preserve disk space. The trade-off is provider rate limits and variable latency, so speed is measured from the room rather than assumed.
- **GitHub-hosted isolated verification:** the build host's unprivileged account cannot access the system Docker socket. The verification workflow uses a clean Linux runner with Docker and the official isolated harness, which also tests the actual pushed contents rather than only the working directory.

## Verification and evidence

The GitHub Actions workflow performs offline layout and mandate checks, then runs the official harness in isolated mode against a fresh checkout. Reports are uploaded as artifacts. The final review also follows each stage's `RUN.md`, checks the user interface, confirms reciprocal literal `@handle` handoffs, scans the room for private values, and verifies that every mandate remains reusable for an unrelated problem.
