# LendStack

A small multi-tenant lending app (Node.js, Express, PostgreSQL) that projects #1 to #4 assess and fix. It is fictional, and so is its data. It was built with planted flaws, each written up as a numbered finding (V-xx).

## Which version do you want?

| Branch | What it is | Use it to |
|---|---|---|
| [`main`](https://github.com/Emmy241/security-portfolio/tree/main) (this one) | **Fixed.** The findings listed below are fixed and tested | See how each flaw was closed |
| [`vulnerable`](https://github.com/Emmy241/security-portfolio/tree/vulnerable) | **Original.** Deliberately insecure | Learn and practise on your own machine only |

[Compare the two](https://github.com/Emmy241/security-portfolio/compare/vulnerable...main) to see every change.

Both are lab builds. Seed users share one published password, so don't put either on a public server.

## Set up the fixed version

You need Docker with Compose, Bash and OpenSSL.

```bash
git clone https://github.com/Emmy241/security-portfolio.git
cd security-portfolio/lendstack
./infra/init-env.sh            # writes .env with new random secrets
docker compose up -d --build   # applies all migrations, then starts the API
curl localhost:3000/healthz
```

Sign in as `owner@acme-lending.test` with the password `Password123!`:

```bash
TOKEN=$(curl -s localhost:3000/api/v1/auth/login -H 'content-type: application/json' \
  -d '{"email":"owner@acme-lending.test","password":"Password123!"}' | jq -r .access_token)
curl -s localhost:3000/api/v1/invoices -H "Authorization: Bearer $TOKEN" | jq
```

Mail goes to MailHog at <http://localhost:8025>. That is where invitation, reset and one-time code messages arrive.

If you ran an older version before, remove its database first with `docker compose down -v`. It still has the old passwords.

## Set up the original version

```bash
git switch vulnerable
```

Then follow `lendstack/README.md` on that branch. Its setup is different.

## What changed for API users

| Action | Now |
|---|---|
| Add a user | An owner calls `POST /api/v1/invitations` with `email` and `role`. The person calls `POST /api/v1/auth/register` with `invitation_token` and `password` (12 characters or more) |
| Stay signed in | Access tokens last 15 minutes. `POST /api/v1/auth/refresh` returns a new access token **and** a new refresh token. Each refresh token works once |
| Change a role | An owner calls `PATCH /api/v1/admin/users/:id/role` with `role` |
| Sign out | `POST /api/v1/auth/logout` ends every session of that user |
| Create a transfer | Send an `Idempotency-Key` header. Repeating the request with the same key returns the first transfer |
| Register a webhook | The URL must be http or https and resolve to public addresses only |

`TRUST_PROXY` in `.env` is 0, so `X-Forwarded-For` is ignored. Set it to the number of proxies in front of the API if you use one.

## Findings

| Finding | Problem | `main` | `vulnerable` |
|---|---|---|---|
| [V-01](../projects/04-oauth-jwt-review/findings/v01-signature-not-verified.md) | Token signature not checked | Fixed | Open |
| V-02 | Key file path built from the token's `kid` (unused code) | Removed | Present, unused |
| [V-03](../projects/04-oauth-jwt-review/findings/v03-refresh-tokens-not-rotated.md) | Refresh tokens not rotated or revoked | Fixed | Open |
| [V-04](../projects/04-oauth-jwt-review/findings/v04-no-token-revocation.md) | Access tokens can't be revoked | Fixed | Open |
| [V-06](../projects/04-oauth-jwt-review/findings/v06-secrets-in-git-history.md) | Secrets committed to Git | Fixed, but old values remain in Git history | Open |
| [V-08](../projects/04-oauth-jwt-review/findings/v08-missing-aud-iss.md) | Audience and issuer not checked | Fixed | Open |
| [V-10](../projects/02-webapp-api-assessment/findings/v10-idor-invoices.md) | Read another tenant's invoice | Fixed | Fixed in the code |
| [V-11](../projects/02-webapp-api-assessment/findings/v11-mass-assignment.md) | Anyone can register as an owner | Fixed | Open |
| [V-12](../projects/02-webapp-api-assessment/findings/v12-sqli.md) | SQL injection in search | Fixed | Open |
| [V-13](../projects/02-webapp-api-assessment/findings/v13-stored-xss.md) | Stored XSS in the admin panel | Fixed | Open |
| [V-14](../projects/02-webapp-api-assessment/findings/v14-ssrf.md) | Webhooks can reach internal services | Fixed | Open |
| V-15 | Database errors shown to the client | Fixed | Open |
| V-16 | No rate limits on sign-in, reset and codes | Fixed, counted per process | Open |
| [V-19](../projects/02-webapp-api-assessment/findings/v19-business-logic.md) | Negative and duplicate transfers | Fixed | Open |
| V-20 | Weak password reset tokens | Fixed | Open |
| [V-30](../projects/01-saas-architecture/findings/v30-tenant-isolation-bypass.md) | Row-level security has no effect | Fixed | Open until its migrations are applied |
| [V-31](../projects/01-saas-architecture/findings/v31-files-no-tenant-isolation.md) | Files have no tenant | Fixed | Open until its migrations are applied |
| [V-32](../projects/01-saas-architecture/findings/v32-admin-export-bypasses-tenant-middleware.md) | Export returns every tenant | Fixed | Fixed in the code |
| [V-33](../projects/01-saas-architecture/findings/v33-no-maker-checker-on-transfers.md) | Users can approve their own transfers | Fixed | Fixed in the code |
| V-41 | Role changes not audited or logged | Fixed | Open: no role-change feature |

**Still open on both branches**

| Finding | Why |
|---|---|
| V-34, card data sent to an LLM | LendStack has no LLM feature, so there is nothing to fix yet |
| V-35, used for two different topics in the docs | The sign-in side effect of V-30 is fixed by migration 002. The fair-lending analysis was never built |
| V-40, some failed sign-ins logged without a user or tenant | Not addressed. Unknown emails have neither |
| V-42, database connections not logged | Needs a database setting. Not addressed |

## Run the tests

The suite builds a fresh database from `infra/postgres/init` and every migration, starts the real server and checks each fix along with normal use. It needs Node 22 (22.22.2 or later), `psql` and a PostgreSQL 16 server you can throw away: it drops and recreates the `lendstack` database and roles there.

```bash
docker run -d --rm --name lendstack-test -p 127.0.0.1:55432:5432 -e POSTGRES_PASSWORD=test postgres:16-alpine
export PGHOST=127.0.0.1 PGPORT=55432 PGUSER=postgres PGPASSWORD=test

cd target-app && npm ci && npm test
cd .. && ./infra/checks/rls-check.sh && ./infra/checks/no-pool-in-repos.sh
```

The last recorded run is in [`test-results.txt`](test-results.txt). [GitHub Actions](../.github/workflows/ci.yml) runs the same checks on every push to `main` and every pull request.

## Folders

| Path | Contents |
|---|---|
| `target-app/src` | The API |
| `target-app/test` | Regression tests |
| `infra/postgres/init` | First-time database setup. It creates the original schema on purpose |
| `infra/migrations` | One file per fix, applied by `infra/migrate.sh` |
| `infra/checks` | Scripts that fail if tenant isolation is weakened |

Setup problems: see [docs/setup.md](../docs/setup.md).
