# #1 — Secure Multi-Tenant SaaS Architecture

| Field | Value |
|---|---|
| **Status** | 4 findings (2 Critical, 2 High), all fixed on `main` through migrations 001, 003, 004 and 009 and code changes. Regression tests and two check scripts (`rls-check.sh`, `no-pool-in-repos.sh`) run in GitHub Actions. Threat model, STRIDE, and compliance overlay complete. |
| **Worked example** | [LendStack](../../lendstack/) — a multi-tenant fintech/lending SaaS built for this portfolio |
| **Findings** | 2 Critical (V-30, V-33), 2 High (V-31, V-32) |
| **Related** | [V-10 (IDOR)](../02-webapp-api-assessment/findings/v10-idor-invoices.md) documented under #2 — same system, different view |
| **Compliance overlay** | PCI DSS 4.0, GLBA 314.4, SOX ITGC, ISO 27001:2022 — mapped per finding in [compliance-overlay.md](compliance-overlay.md) |

**Contents:** [TL;DR](#tldr) · [Problem](#problem) · [Approach](#approach) · [Findings](#what-i-built--findings) · [Threat model](#threat-model) · [Compliance overlay](#compliance-overlay) · [CI check](#the-ci-check--least-privilege-as-a-technical-control) · [Maker-checker gate](#the-maker-checker-gate--defense-at-the-data-layer-not-just-the-route) · [Evidence](#evidence) · [Design principles](#architecture-design-principles-applied) · [What's in progress](#whats-in-progress-honest-scope) · [How to reproduce](#how-to-reproduce) · [Related projects](#related-projects) · [What I'd do differently](#what-id-do-differently)

---

## TL;DR

A multi-tenant SaaS platform that **looks** like it has tenant isolation and financial controls. It doesn't have either. Four findings — two Critical, two High — demonstrate this end to end, all with reproducible evidence against a real, running system.

The story isn't "here are some bugs." The story is: **defense in depth is a claim, and the platform failed on every layer simultaneously.** RLS was enabled but inert (V-30). The tenant middleware was correctly written but bypassed by repositories (V-32). Files had no tenant column at all (V-31). Money-movement approval had a `created_by` and `approved_by` column but never compared them (V-33).

Each finding is individually fixable. The **architecture** problem is that the system was designed as though defense in depth worked, and no single layer did. That's the review this project delivers — and it delivers it with the fix, not just the finding: all four are remediated via versioned migrations with CI-enforced prevention. See [`evidence/main-vs-secure-reference.txt`](evidence/main-vs-secure-reference.txt) for the before/after summary.

> **Branch names in the evidence:** when it was captured, `main` was the vulnerable version and `secure-reference` was the fixed one. Neither name means that now: `main` is fixed, and the original is on [`vulnerable`](https://github.com/Emmy241/security-portfolio/tree/vulnerable).

---

## Problem

Multi-tenant SaaS platforms fail in a specific, well-documented pattern: the tenant boundary exists at the application layer, the database layer, and the query layer — and **each layer assumes the others work**. When one layer's defense silently fails, the others don't catch it. The system continues to look isolated while leaking everything.

In a fintech/lending platform, the consequences extend beyond confidentiality:

- **Cross-tenant reads** (V-30, V-31, V-32) leak another tenant's customers, invoices, and — via `storage_path` disclosure — the layout of the on-disk file store.
- **Self-approved money movements** (V-33) violate segregation of duties, a control that PCI DSS 6.4.2, GLBA 314.4(c), SOX ITGC, and ISO 27001:2022 A.5.3 all require. In a lending platform, this isn't a compliance formality — it's the control that turns a single malicious insider into a two-person conspiracy.

The problem this project addresses: **can I demonstrate that a platform claiming tenant isolation and financial controls doesn't actually have them, and prove it with the same rigor that would be expected of an architecture review — threat model, STRIDE per boundary, compliance overlay, and CI enforcement — rather than a list of bugs?**

LendStack is the worked example. It's a small enough system to reason about end to end, and real enough that the failures are the same shape they'd be at scale.

---

## Approach

The methodology follows five principles. Each is a choice, and each is defensible:

1. **Findings are the evidence; the architecture narrative is the deliverable.** The four findings aren't the review — they're what the review *produced*. The threat model, STRIDE analysis, and compliance overlay are what turn the findings into an architecture review rather than a pentest report.

2. **Name the layer that failed, and the layer that should have caught it.** Every finding explicitly states: (a) the bug, (b) the defense-in-depth layer that was supposed to catch it, (c) why that layer didn't. V-30 states "the app role owns RLS-enabled tables, so RLS doesn't fire." V-32 states "the route correctly wires the tenant middleware, and the repository bypasses it." This layering is the entire point.

3. **Remediate at the layer where the finding lives, and enforce it in CI.** V-31 is a schema problem — the fix is an `ALTER TABLE`, not a code change. V-32 is a code-pattern problem — the fix is a lint rule that fails the build on `req.pool.query` in repositories, not just a one-line patch. Every finding names its CI-level remediation, not just its code-level fix.

4. **Compliance mapping is a control check, not a checklist.** Each finding maps to specific compliance requirements — not "this relates to PCI" but "this violates PCI DSS 6.4.2, which requires X, and here's the specific control gap." See [`compliance-overlay.md`](compliance-overlay.md) for the full mapping.

5. **Fixes are versioned migrations.** On `main`, `docker compose up` applies them before the API starts. On `vulnerable`, they are applied by hand, so the database can be seen before and after.

---

## What I built — findings

Severity is my rating, which includes business impact. The CVSS column is the v3.1 base score. Where the two differ, the finding says why.

| Finding | Severity | CVSS 3.1 | Impact | Layer that failed |
|---|---|---|---|---|
| [**V-30** — RLS bypass via table ownership](findings/v30-tenant-isolation-bypass.md) | **Critical** | 8.1 High | Every tenant-scoped table returns all tenants' rows to any authenticated user | Database (RLS policy inert because app role owns tables, no FORCE) |
| [**V-31** — Files table has no tenant isolation](findings/v31-files-no-tenant-isolation.md) | High | 6.5 Medium | Cross-tenant file metadata + `storage_path` disclosure | Schema (no `tenant_id` column) + application (repo bypasses middleware) + RLS (policy is a join) |
| [**V-32** — Admin export bypasses tenant middleware](findings/v32-admin-export-bypasses-tenant-middleware.md) | High | 6.5 Medium | Cross-tenant invoice export via a single authenticated GET (2969 bytes = all tenants' records) | Application (repository uses `req.pool` instead of `req.withTenant`) |
| [**V-33** — No maker-checker on transfers](findings/v33-no-maker-checker-on-transfers.md) | **Critical** | 6.5 Medium | Transfer created and self-approved by the same user; DB records `self_approved = t` | Application (approval route doesn't compare `created_by` vs `req.user.id`) + database (no `CHECK` constraint) |

**Companion finding (documented under #2):**

- [**V-10** — IDOR on `/invoices/:id`](../02-webapp-api-assessment/findings/v10-idor-invoices.md) — same "tenant boundary not enforced" pattern, documented in the web/API assessment project because the exploitation path is a direct HTTP request.

### The coherent story across the four findings

V-30, V-31, and V-32 all demonstrate the same root cause — **the tenant boundary is enforced in some layers and assumed in others, and the assumed layers don't work.** V-33 demonstrates the *same failure mode applied to a different control*: segregation of duties has data-model support (`created_by` vs `approved_by` columns) and no enforcement.

The narrative that connects them: **the codebase reads as a system with tenant isolation and financial controls. It is a system with neither.** Every layer that looks like a control — RLS policies, tenant middleware, `created_by`/`approved_by` columns, role-based route guards — is present and non-functional in a specific, verifiable way.

This is what a reviewer needs to see: not "you have four bugs" but "you have a systematic gap between what the code looks like it enforces and what it actually enforces, and here are four examples of the pattern."

---

## Threat model

LendStack has [six trust boundaries](threat-model.md), each analyzed with STRIDE:

| # | Boundary | Findings | Findings fixed |
|---|---|---|---|
| 1 | Client ↔ API | V-01, V-03, V-04, V-08, V-11, V-16, V-20 | ✅ All fixed, under #2 and #4 |
| 2 | Tenant ↔ Tenant | **V-10, V-30, V-31, V-32** | ✅ All fixed |
| 3 | Application ↔ Database | V-30, V-31, V-42 | ✅ V-30, V-31 fixed; V-42 open |
| 4 | User ↔ Role | V-11, **V-33**, V-41 | ✅ V-11, V-33 fixed; V-41 open |
| 5 | Application ↔ External Services | V-14, V-34 | ✅ V-14 fixed; V-34 has no code yet |
| 6 | Operator ↔ Production | V-06, V-35, V-42 | ⚠️ V-06 fixed except Git history; V-42 open |

Full STRIDE analysis per boundary, plus the "what the boundaries reveal" narrative, is in [`threat-model.md`](threat-model.md).

**The key insight from the threat model:** the highest-severity findings are *not* on boundary 1 (the obvious internet-facing attack surface). They're on boundaries 2, 3, and 4 — where the controls looked correct but weren't. That's what a STRIDE-driven, boundary-based threat model surfaces that a vulnerability scan doesn't.

---

## Compliance overlay

The four findings map to specific regulatory controls across PCI DSS 4.0, GLBA Safeguards Rule, SOX ITGC, and ISO 27001:2022. The full control-by-control mapping is in [`compliance-overlay.md`](compliance-overlay.md).

**The strongest compliance story** is V-33 / ISO 27001 A.5.3 (segregation of duties). The control isn't subtle — ISO 27002:2022 states segregation of duties "should be used to reduce the risk of fraud and error by requiring two people to complete a task." LendStack's transfer flow has the exact task and the exact gap. The fix (migration 003 + DB constraint) directly satisfies the ISO control.

**The compliance overlay is not a checklist** — it names which controls are technically addressable (and fixed), which are still open or not built (V-34, V-41, V-42), and which are organizational (Qualified Individual, IR plan, audit review process) and therefore out of technical scope. That honesty is the point.

---

## The CI check — least-privilege as a technical control

V-30's remediation introduces the artifact that makes the architecture review *actionable* rather than advisory: a CI check that fails the build if the database configuration drifts back to the vulnerable state.

The check reads the PostgreSQL catalogs and fails the build on any of these:

1. A table owned by the app role (`lendstack_app`)
2. A table without row-level security enabled and forced
3. A table without a `tenant_id` column (V-31)
4. The app role being a superuser or holding `BYPASSRLS`

It looks at every table in the schema, so a new one is covered without editing the script. Before the migrations it fails; after them it passes.

**Why this is the centerpiece of the project, not an afterthought:** every other finding can be described as "here's a bug and here's the fix." That's a pentest. The CI check is what converts "we fixed it" into "we can't un-fix it accidentally." Every finding in this review has a check script or a regression test that keeps the fix from drifting back.

**Status:** ✅ **Complete.** `infra/checks/rls-check.sh` exists at `lendstack/infra/checks/rls-check.sh`, fails before migrations are applied (exit 1, listing every table where the app role owns it or `FORCE RLS` is unset), and passes after them. The captured runs are in [`evidence/before/ci-check-fail.txt`](evidence/before/ci-check-fail.txt) and [`evidence/after/ci-check-pass.txt`](evidence/after/ci-check-pass.txt).

---

## The maker-checker gate — defense at the data layer, not just the route

V-33's remediation introduces the second load-bearing artifact: a database-level `CHECK` constraint that prevents self-approval even if a future route handler forgets to check.

```sql
ALTER TABLE transfers
  ADD CONSTRAINT transfers_no_self_approval
  CHECK (approved_by IS NULL OR approved_by != created_by);
```

The application-level check (in `approveTransfer`) is the user-facing control — it returns a proper 403 with a clear error message. The database constraint is the invariant — it cannot be bypassed by any code path, including a future route handler, an administrative script, or a migration. Both are required:

- **Application check without the constraint** fails silently on any alternate write path.
- **Constraint without the application check** fails with a 500 instead of a 403 — the user doesn't get a clear message, and the SOC can't distinguish attempted attack from bug.

Together, they enforce maker-checker as an architectural property, not a convention.

**Status:** ✅ **Complete.** Applied via migration `003-fix-v33-maker-checker.sql`. The migration includes a data-remediation step (historical self-approved transfers reverted to `pending`, fact preserved in `audit_log` with action `self_approval_remediated`) before adding the `CHECK` constraint — the production gotcha that this kind of migration always hits. Verified: self-approval returns 403, alternate-user approval returns 204, and a direct SQL `UPDATE` that sets `approved_by = created_by` hits the constraint. Evidence in [`evidence/after/v33-fix-verification.txt`](evidence/after/v33-fix-verification.txt).

---

## Evidence

| File | What it proves |
|---|---|
| [`main-vs-secure-reference.txt`](evidence/main-vs-secure-reference.txt) | The before/after summary — all four findings closed |
| [`before/v30-query.txt`](evidence/before/v30-query.txt) | Before migrations: RLS returns 3 rows (all tenants) |
| [`before/rls-bypass.png`](evidence/before/rls-bypass.png) | The same query as a screenshot |
| [`before/ci-check-fail.txt`](evidence/before/ci-check-fail.txt) | Before migrations: `rls-check.sh` lists every violated table |
| [`after/v30-query.txt`](evidence/after/v30-query.txt) | After migrations: RLS returns 1 row (correct tenant) |
| [`after/v30-ownership.txt`](evidence/after/v30-ownership.txt) | After migrations: tables owned by `lendstack_owner`, `relforcerowsecurity = t` |
| [`after/ci-check-pass.txt`](evidence/after/ci-check-pass.txt) | After migrations: `rls-check.sh` passes |
| [`after/v10-v31-v32-closed-by-v30-fix.txt`](evidence/after/v10-v31-v32-closed-by-v30-fix.txt) | V-10, V-31 and V-32 after the V-30 fix |
| [`v31-cross-tenant-file.json`](evidence/v31-cross-tenant-file.json) | Pre-fix: Acme's token returns Beta's file and `storage_path` |
| [`v32-cross-tenant-export.json`](evidence/v32-cross-tenant-export.json) | Pre-fix: 15 invoices, 3 tenants returned |
| [`v33-self-approval.txt`](evidence/v33-self-approval.txt) | Pre-fix: 204 on self-approval |
| [`v33-db-state.txt`](evidence/v33-db-state.txt) | Pre-fix: `self_approved = t` in the database |
| [`after/v33-fix-verification.txt`](evidence/after/v33-fix-verification.txt) | Post-fix: 403, database constraint and audit event |
| [`after/v33-constraint-violation.txt`](evidence/after/v33-constraint-violation.txt) | Post-fix: direct `UPDATE` rejected by `CHECK` |

The current state is covered by [`architecture.test.js`](../../lendstack/target-app/test/architecture.test.js), with output in [`lendstack/test-results.txt`](../../lendstack/test-results.txt). Everything runs locally: no proprietary tooling, paid tier or cloud account.

---

## Architecture design principles applied

These are the meta-observations the finding set demonstrates. They're worth stating explicitly because they're the actual transferable skill — the findings are specific, but the pattern is general:

1. **"Defense in depth" is a claim that requires verification, not a fact that comes from layering.** V-30/31/32 all demonstrate three-layer controls where all three layers failed. A reviewer who asks "do you have RLS?" gets a "yes." A reviewer who asks "does RLS actually filter?" gets a "no." The architecture review is the difference between those two questions.

2. **Configuration that looks secure is a specific attack surface.** RLS enabled + policy present = the appearance of isolation. The actual protection depends on `FORCE`, ownership, `BYPASSRLS`, and whether queries run in a session with `app.tenant_id` set. Four conditions, any of which can silently fail. The architecture review is the practice of enumerating those conditions and verifying each one.

3. **Schema absence is harder to catch than code bugs.** V-31 (`files` has no `tenant_id`) is invisible to a code review that reads SQL. The query has no missing filter — it has a missing column to filter on. Schema-level tenant isolation has to be a CI check, not a convention, because "remember to add `tenant_id` to every new table" is a rule that gets forgotten.

4. **Financial controls are integrity controls, and they need data-layer enforcement.** V-33's `self_approved = t` is a database record, not an API error — which means the control gap is verifiable from the data, not just from the code. The maker-checker constraint at the DB layer is the enforcement that survives refactors, library swaps, and developer turnover. Application-layer checks alone are conventions; constraints are properties.

5. **The fix needs a check that keeps it fixed.** The code fix closes the specific instance. The CI check prevents the class. "Here's a fix" is a patch; "here's a fix and here's how we catch the next instance" is engineering.

6. **Adversarial review needs a working exploit, not just a code walk.** All four findings were demonstrated against a running system, not inferred from code reading. Code review says "this looks wrong." Verification says "the token returns Beta's invoice."

---

## What's in progress (honest scope)

| Deliverable | Status | Notes |
|---|---|---|
| 4 findings with reproducible evidence | ✅ Complete | V-30 (Critical), V-31 (High), V-32 (High), V-33 (Critical) |
| Companion finding V-10 (IDOR) | ✅ Complete | Documented under #2, cross-referenced here |
| V-30 fix (migrations 001, 002 and 009) | ✅ Complete | Ownership reassigned to `lendstack_owner`, `FORCE RLS`, login-lookup policy, RLS on `tenants` |
| V-31 fix (migration 004) | ✅ Complete | `files.tenant_id` backfilled + `NOT NULL` + FK + column-based RLS policy |
| V-32 fix (code + check) | ✅ Complete | `exportInvoices` uses `req.withTenant`; `no-pool-in-repos.sh` prevents regression |
| V-33 fix (migration 003) | ✅ Complete | DB constraint `transfers_no_self_approval`; self-approval returns 403 + audit event |
| Regression tests and CI workflow | ✅ Complete | [`architecture.test.js`](../../lendstack/target-app/test/architecture.test.js), [`ci.yml`](../../.github/workflows/ci.yml) |
| Threat model, STRIDE, compliance overlay | ✅ Complete | [`threat-model.md`](threat-model.md), [`compliance-overlay.md`](compliance-overlay.md) |
| V-34 — cardholder data in LLM path | Not started | LendStack has no LLM feature, so there is nothing to test or fix |
| V-41 — role changes not audited | Open | There is no role-change endpoint. Invitations, which now grant roles, are written to `audit_log` |
| V-42 — database connections not logged | Open | Needs `log_connections` in the database configuration |

---

## How to reproduce

**The fixed version (`main`).** Follow the [LendStack README](../../lendstack/README.md). Migrations run on their own, so the queries below return the safe result.

**The original (`vulnerable`).** Switch to that branch and follow the setup in its `lendstack/README.md`. Migrations 001 to 005 are applied by hand there. What you can see before and after:

| Finding | Before migrations | After migrations |
|---|---|---|
| V-30, RLS query below | 3 rows, one per tenant | 1 row |
| V-31, another tenant's file | 500 (the query expects a column that isn't there yet) | 404 |
| V-32, export | 5 invoices (fixed in the code) | 5 invoices |
| V-33, self-approval | 403 (fixed in the code) | 403, and refused by the database |

The evidence for V-31, V-32 and V-33 was captured on an earlier version of the code, before those query and route fixes. That version is not in this repository.

```bash
docker compose exec -T postgres psql -U lendstack_app -d lendstack <<'SQL'
SET app.tenant_id = 'a0000001-0000-4000-8000-000000000001';
SELECT tenant_id, count(*) FROM invoices GROUP BY tenant_id ORDER BY tenant_id;
SQL
```

---

## Related projects

- **[#2 — Web Application & API Security Assessment](../02-webapp-api-assessment/)** — Same LendStack target, offensive-review lens. V-10 (IDOR) is documented there because the exploitation path is direct HTTP; the architecture-level cause (missing tenant filter + inert RLS) is the same V-30 finding.
- **[#3 — SIEM Detection Engineering](../03-siem-detection/)** — LendStack's auth + admin + money logs feed #3's detection rules. V-33's fix (the `transfer.approval_denied` event on a self-approval attempt) creates the log signal that #3's planned LDS-MONEY-001 rule detects.
- **[#4 — OAuth & JWT Security Review](../04-oauth-jwt-review/)** — LendStack's auth layer is #4's target. V-01 (JWT signature not verified) is documented there; V-30's remediation adds the tenant context that a correct JWT signature would scope.
- **[#5 — Enterprise SOC Simulation Lab](../05-soc-lab/)** — LendStack is one of two log sources in the SOC lab (alongside Windows Event Logs / Sysmon / packet capture).

---

## What I'd do differently

Three things, in order of how much they'd have changed the review:

1. **Write the trust-boundary diagram and STRIDE first, findings second.** I found the vulnerabilities, then started drafting the architecture narrative. But the natural flow is the opposite: draw the six boundaries, run STRIDE per boundary, and then the findings fall out as "the specific instances of each threat." Doing it in the reverse order means the findings came first and the architecture is retrofitted — which is honest, but less elegant than the ideal. Next time: draw the boundary diagram in the first hour of the review, before opening the codebase.

2. **Write the compliance overlay early, not last.** I rated V-30 and V-33 as Critical based on technical impact, then later mapped them to PCI/GLBA/SOX/ISO requirements. The stronger approach is to start from the standard's requirements, ask "does this control work?", and let the finding emerge from the compliance gap. V-33's "segregation of duties" finding would have been found in half the time if I'd started from ISO 27001 A.5.3 rather than reading the transfer route.

3. **Migrate and remediate in the same commit as the finding.** The fixes landed after the findings, which meant the finding files had to be revisited to add the "fixed" sections. Ideally each finding's file, migration, and CI check land together — one commit per finding, complete. That's how a real security team closes a ticket.

None of these are "the review failed." They're the gap between "good architecture review" and "real production engagement." Naming the gap is what makes the review credible rather than inflated.
