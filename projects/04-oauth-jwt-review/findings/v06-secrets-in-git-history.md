# V-06 — Database Credentials Committed to Git

| Field | Value |
|---|---|
| **ID** | V-06 |
| **Severity** | Critical |
| **CVSS 3.1** | 7.5 High (`AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`) |
| **Rating note** | Rated Critical, one band above the score, on business impact (see the severity note). |
| **CWE** | CWE-540: Inclusion of Sensitive Information in Source Code |
| **OWASP** | A07:2021: Identification and Authentication Failures |
| **Component** | `lendstack/.env` |
| **Status** | Fixed on `main`, except old values in Git history. See [Status](#status). |
| **Introduced** | `82a219c`, the first commit in this repository. The output below shows `c6625f9`, from an earlier history that is not published here. |

## Status

**Branch `main`:** fixed and retested. `.env` is no longer tracked, and the passwords that were also written in `01-roles.sql` are gone. Every secret comes from the environment, and each setup generates its own. The old app password was refused by a database built from this branch (checked by hand). `JWT_SECRET` was never used by the code, so it was removed.

**Not done:** the old values are still in the Git history, on the `vulnerable` branch and in any clone. History was not rewritten. Treat those values as public and never reuse them. There is no secret scan in CI yet.

- **Code:** [`target-app/src/config.js`](../../../lendstack/target-app/src/config.js), [`.env.example`](../../../lendstack/.env.example), [`infra/init-env.sh`](../../../lendstack/infra/init-env.sh), [`infra/postgres/init/01-roles.sql`](../../../lendstack/infra/postgres/init/01-roles.sql)
- **Tests** in [`target-app/test/setup.test.js`](../../../lendstack/target-app/test/setup.test.js): "V-06: the app refuses to start without DATABASE_URL"; "V-06: database setup refuses to run without role passwords"; "V-06: no .env file is tracked and .env.example holds no values for secrets"

**Branch `vulnerable`:** still open. That branch keeps the code this finding describes.

The rest of this page describes the original code.

## Summary

The `.env` file holding LendStack's real configuration is committed to the repository. It contains the Postgres superuser password, the application and read-only role passwords, a full `DATABASE_URL` and a `JWT_SECRET`. Anyone who can read the repository can read them.

The leaked application credentials were used to connect directly to Postgres as `lendstack_app`, bypassing the API, its authentication and its logging.

**Severity note:** this is rated Critical on business impact. The credentials reach the database that holds every tenant's lending data, and a database password can't be revoked as easily as a session. The CVSS vector scores only what was demonstrated: a successful connection with read access, over a network path that exists in the lab. Write access with the same role was not tested, and would raise the score.

## Evidence

### 1. The file is tracked

```bash
git ls-files | grep '\.env$'
# lendstack/.env

git log --oneline -- lendstack/.env
# c6625f9 chore: M0 — LendStack stack green (5 services, seed, RLS planted, log pipeline verified)
```

### 2. It holds live secrets (values redacted here)

```text
POSTGRES_USER=<redacted>
POSTGRES_PASSWORD=<redacted>
APP_DB_USER=lendstack_app
APP_DB_PASSWORD=LendStack_App_****
RO_DB_USER=<redacted>
RO_DB_PASSWORD=<redacted>
DATABASE_URL=postgres://lendstack_app:****@...
JWT_SECRET=<redacted>
```

### 3. The credentials work

Connecting with the committed application password, outside the API:

```text
 current_user  | current_database
---------------+------------------
 lendstack_app | lendstack
(1 row)
```

Full output: [`evidence/v06-live-credential-proof.txt`](../evidence/v06-live-credential-proof.txt).

## Root cause

- `.env` was never added to `.gitignore`. The repository relies on people remembering not to commit it.
- There is no pre-commit or CI secret scan, so nothing stopped it.
- The same credentials are used across environments, so a leak from development is a leak from production.

## Impact

- **Direct database access** as the application role, skipping authentication, rate limits and the `lendstack:auth` audit trail.
- **Chains with other findings:** combined with V-30 (RLS bypass), a direct connection can read across tenants. See [#1](../../01-saas-architecture/).
- **Persistence:** the secrets stay in Git history even after the file is deleted, and in every clone and fork made before that.

## Fix

Order matters: rotate first, because removing the file doesn't un-leak anything.

1. **Rotate every secret in the file:** the three database passwords and `JWT_SECRET`. Treat the old values as public.
2. **Stop tracking the file:** `git rm --cached lendstack/.env`, add `.env` to `.gitignore`, and keep only `.env.example` with placeholder values.
3. **Purge history** with `git filter-repo --path lendstack/.env --invert-paths`, then force-push and ask collaborators to re-clone. This reduces exposure but doesn't replace step 1.
4. **Use separate credentials per environment,** so a development leak can't reach production.

## Prevention

- Add a secret scan to CI (for example `gitleaks detect`) and fail the build on any hit.
- Add the same scan as a pre-commit hook, so secrets are caught before they leave the laptop.
- Enable GitHub secret scanning and push protection on the repository.

## Retest

| Check | Result on `main` |
|---|---|
| `git ls-files \| grep '\.env$'` returns nothing | Pass |
| `gitleaks detect --log-opts="--all"` reports no secrets in history | Not run. It would fail, because history was not purged |
| Connecting with the old `lendstack_app` password fails with `password authentication failed` | Pass |
| The application starts with new credentials from the environment | Pass |

## Note on this lab

LendStack is a deliberately vulnerable reference build, and these credentials only ever existed in the lab. The file stays on the `vulnerable` branch on purpose so the finding can be reproduced. In a real engagement, step 1 would happen the same day the finding was reported.
