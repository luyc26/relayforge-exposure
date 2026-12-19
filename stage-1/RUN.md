# Stage 1 — Exposure

## Build

```bash
docker build -t exposure-stage1 ./stage-1
```

## Run

```bash
docker run --rm -p 8080:8080 -e PORT=8080 -v exposure-data:/data exposure-stage1
```

The service listens on `$PORT` (default 8080) and is ready when `GET /health` returns `200`.

## Notes
- State is stored in `/data/state.db` (SQLite WAL, fsync) inside the container; mount a volume at `/data` to preserve state across restarts.
- No manual setup required.
