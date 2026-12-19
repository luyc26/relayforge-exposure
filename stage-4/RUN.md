# Stage 4 — Exposure

## Build

```bash
docker build -t exposure-stage4 ./stage-4
```

## Run

```bash
docker run --rm -p 8080:8080 -e PORT=8080 -v exposure-data:/data exposure-stage4
```

The service listens on `$PORT` (default 8080) and is ready when `GET /health` returns `200`.

## Stage 4 API notes
- `POST /advisories/{id}/amendments` (feed): `{day, ranges?, severity?}`; updates current advisory fields, sets `amended_day`.
- `POST /advisories/{id}/withdrawal` (feed): `{day}`; sets `withdrawn_day`; withdrawn advisories expose nothing and reject amend/withdraw/exploited (`409 withdrawn`).
- `POST /advisories/{id}/exploited` accepts optional `since` (0..day). `since < published_day` => `409 before_publication`; `exploited_day` becomes `since`.
- `POST /acceptances` (team own / ops): `{deployment_id,advisory_id,until,day}` records accepted risk; exposure records include `accepted_until`.
- Late scans: scan `day` may be up to 14 lower than highest accepted day; lower => `409 stale_time`. `last_scan_day` is highest scan day.
- `GET /exposures` and `GET /summary` accept `known` together with `as_of` (`as_of <= known <= highest_day`; `known` without `as_of` or invalid => `422`, checked after `as_of`).
- `POST /_test/import` accepts stage-3 exports; after stage-3 import scans before imported highest day => `409 stale_time`, and `known` before imported highest day => `422`.
- `GET /dashboard` remains available without auth.

## Smoke

```bash
python3 stage-4/smoke_stage4.py
```

## Notes
- State is stored in `/data/state.db` (SQLite WAL) inside the container; mount a volume at `/data` to preserve state across restarts.
- No manual setup required.
