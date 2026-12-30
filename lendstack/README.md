# LendStack: original vulnerable version

> [!WARNING]
> **This branch is deliberately insecure. Never deploy it. Run it on your own machine only.**
> It keeps the original version of LendStack for learning, with known secrets and open vulnerabilities. The fixed version is on [`main`](https://github.com/Emmy241/security-portfolio/tree/main).

LendStack is a small multi-tenant lending app (Node.js, Express, PostgreSQL). It is fictional, and so is its data. It was built with planted flaws so the findings in projects #1, #2 and #4 can be reproduced.

## Which version do you want?

| Branch | What it is |
|---|---|
| [`main`](https://github.com/Emmy241/security-portfolio/tree/main) | **Fixed.** Start here if you want to see how it should be done |
| [`vulnerable`](https://github.com/Emmy241/security-portfolio/tree/vulnerable) (this one) | **Original.** For learning and practice on your own machine |

[Compare the two](https://github.com/Emmy241/security-portfolio/compare/vulnerable...main)

## Before you start

- Use a machine or virtual machine you control, on a network you trust.
- Keep the ports bound to `127.0.0.1`, as `docker-compose.yml` sets them.
- The passwords in `.env` are public. Don't reuse them anywhere.
- Only test your own copy.

## Set up

You need Docker with Compose.

```bash
git clone -b vulnerable https://github.com/Emmy241/security-portfolio.git
cd security-portfolio/lendstack
docker build -t lendstack-api-test ./target-app
docker compose up -d
curl localhost:3000/healthz
```

The database starts without its migrations. To apply them:

```bash
for m in infra/migrations/00*.sql; do
  docker compose exec -T postgres psql -U postgres -d lendstack < "$m"
done
```

To remove everything afterwards: `docker compose down -v`.

## What is open on this branch

Some findings were already fixed before this branch was cut, so not everything the finding pages describe can be reproduced here.

| Finding | Before migrations | After migrations 001 to 005 |
|---|---|---|
| V-01, token signature not checked | Open | Open |
| V-02, key file path built from `kid` | Present in unused code | Present in unused code |
| V-03, refresh tokens not rotated | Open | Not reachable: refresh fails for everyone |
| V-04, access tokens can't be revoked | Open | Open |
| V-06, secrets committed to Git | Open | Open |
| V-08, audience and issuer not checked | Open | Open |
| V-10, read another tenant's invoice by ID | Fixed in the code | Fixed in the code |
| V-11, register as an owner of any tenant | Open | Open |
| V-12, SQL injection in search | Open | Open |
| V-13, stored XSS in the admin panel | Not reachable: the memo table doesn't exist yet | Open |
| V-14, webhooks can reach internal services | Open | Open |
| V-15, database errors shown to the client | Open | Open |
| V-16, no rate limits | Open | Open |
| V-19, negative and duplicate transfers | Open | Open |
| V-20, weak password reset tokens | Open | Not reachable: reset finds no user |
| V-30, row-level security has no effect | Open | Fixed by 001 |
| V-31, files have no tenant | Column missing. The endpoint returns 500 | Fixed by 004 |
| V-32, export returns every tenant | Fixed in the code | Fixed in the code |
| V-33, approve your own transfer | Fixed in the API, no database constraint | Fixed by 003 as well |

V-34, V-40, V-41 and V-42 are open on both branches. See the [README on `main`](https://github.com/Emmy241/security-portfolio/blob/main/lendstack/README.md#findings).

Known bugs, left as they are: creating an invoice always returns 500. After the migrations, `/users/me` returns no user, and refresh and password reset stop working.

The finding pages are in [project 1](../projects/01-saas-architecture/findings/), [project 2](../projects/02-webapp-api-assessment/findings/) and [project 4](../projects/04-oauth-jwt-review/findings/).
