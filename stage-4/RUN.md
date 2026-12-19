# Stage 3 — Exposure

## Build

```bash
docker build -t exposure-stage3 ./stage-4
```

## Run

```bash
docker run --rm -p 8080:8080 -e PORT=8080 -v exposure-data:/data exposure-stage3
```

The service listens on `$PORT` (default 8080) and is ready when `GET /health` returns `200`.

## Stage 3 API notes
- `POST /releases` accepts optional `requires` (max 10, same-ecosystem range objects); response includes `requires` (`[]` when absent).
- `GET /exposures` and `GET /summary` accept `as_of` (0..highest accepted day). On `/exposures`, `as_of` is validated after `limit` and `after`.
- `GET /deployments/{deployment_id}` accepts `as_of` and returns deployment state as of end of that day.
- Exposure records include `via` (top-level package names reaching the exposed package).
- `POST /_test/import` accepts stage-2 export documents; `as_of` earlier than imported stage-2 highest day is `422`.
- `GET /dashboard` remains available without auth.

## Smoke

```bash
python3 stage-4/smoke_stage3.py
```

## Notes
- State is stored in `/data/state.db` (SQLite WAL) inside the container; mount a volume at `/data` to preserve state across restarts.
- No manual setup required.
