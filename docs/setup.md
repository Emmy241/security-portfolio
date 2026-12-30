# LendStack setup notes

The setup steps are in the [LendStack README](../lendstack/README.md). This page
lists problems met along the way and how to fix them.

## Docker / BuildKit / Bake

- **Symptom:** `docker compose build` fails with
  `Error response from daemon: the Dockerfile (Dockerfile) cannot be empty`
  despite a valid ~200-byte Dockerfile.
- **Cause:** Compose v2.29+ builds via Bake by default; Bake requires
  `buildx`. When `buildx` is absent or broken, the error message is
  misleading.
- **Fix:** Install `docker-buildx-plugin` via package manager
  (`sudo apt install docker-buildx-plugin`). Verify with
  `docker buildx version`. Fallback: `DOCKER_BUILDKIT=0 docker compose up -d --build`
  (deprecated in Compose v2.39+; internal builder removed in v5).
- **Verification:** `docker build ./target-app` should succeed on its own.

## YAML indentation

- **Symptom:** `validating docker-compose.yml: additional properties 'api' not allowed`.
- **Cause:** service name (`api:`, `postgres:`) dedented to column 0,
  read as a top-level key instead of a service under `services:`.
- **Fix:** indent each service two spaces under `services:`.
- **Preflight:** `docker compose config --quiet && echo VALID` after every edit.

## Settings and old volumes

- **Symptom:** `required variable POSTGRES_PASSWORD is missing a value`.
- **Fix:** run `./infra/init-env.sh`. It writes `.env` with random secrets.
- **Symptom:** `password authentication failed for user "lendstack_app"`.
- **Cause:** the database volume was created with other passwords. They are
  only read the first time the volume is set up.
- **Fix:** `docker compose down -v`, then start again. This deletes the lab data.

## Port conflicts

- **Symptom:** `failed to bind host port 127.0.0.1:3000/tcp: address already in use`.
- **Cause:** another process or stale container holds port 3000.
- **Fix:** `sudo ss -tlnp | grep ':3000'` → kill the holder, or remap
  the host side in `docker-compose.yml` (e.g. `127.0.0.1:3100:3000`).

## fluent-bit

- **`Format` on the `file` output** does NOT accept `json` or `json_lines`.
  Valid values: `out_file`, `plain`, `csv`, `ltsv`, `template`.
  Use `plain` for NDJSON without the `time`/`tag` wrapper.
- **Container exits with no visible error:** Compose `ps` may show `Up`
  but the process aborted within a second. Check
  `docker compose logs fluent-bit` or `docker compose ps -a` for the
  true state.
- **No `cat`, `sh`, or coreutils in the image:** read the output volume via
  `docker run --rm -v lendstack_fluent-out:/data alpine cat /data/out`.
- **Cold start misses existing log content:** `tail` reads from EOF like
  `tail -f`. Set `Read_from_Head On` in `fluent-bit.conf` so a fresh
  container ingests the full `api.log`.

## Postgres / RLS

- **`relrowsecurity = t` but RLS is inert:** the app role is the table
  owner. Without `ALTER TABLE ... FORCE ROW LEVEL SECURITY`, policies do
  not apply to the owner. This is the planted V-30 condition. Migration 001
  fixes it, and `docker compose up` applies it.
- **Row counts across tenants:** `SELECT tenant_id, count(*) FROM invoices GROUP BY 1`
  as `lendstack_app`, with `app.tenant_id` set, returns 1 row on `main`: RLS is
  enforced. On `vulnerable`, before its migrations, it returns 3 (one per tenant).
