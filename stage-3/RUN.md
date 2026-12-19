# Stage 3 — Exposure

## Build

```bash
docker build -t exposure-stage3 ./stage-3
```

## Run

```bash
docker run --rm -p 8080:8080 -e PORT=8080 -v exposure-data:/data exposure-stage3
```

The service listens on `$PORT` (default 8080) and is ready when `GET /health` returns `200`.

## Notes
- State is stored in `/data/state.db` (SQLite WAL) inside the container; mount a volume at `/data` to preserve state across restarts.
- No manual setup required.
