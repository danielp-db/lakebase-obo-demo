# OBO Lakebase Writer

A Databricks App that **writes to a Lakebase (Postgres) table on behalf of the
signed-in user (OBO)** — not as the app's service principal — and demonstrates
the governance that comes with it: Row-Level Security, a row-level change audit,
and a DDL audit.

The same `INSERT` runs two ways via a UI toggle:

- **SP** — connect as the app service principal.
- **OBO** — connect on behalf of the user, forwarding the user's token to mint the
  Lakebase credential.

Every row stores `db_actor = current_user` (the Postgres role), so the table
**proves** which Databricks identity performed the write: the user's email under
OBO, the service principal otherwise.

## Architecture

```
Browser ─(user OAuth)─▶ Apps proxy ──▶ obo-lakebase-writer (FastAPI)
                          sets X-Forwarded-Access-Token + X-Forwarded-Email
                                            │
                  mode=obo │                │ mode=sp
                           ▼                ▼
        WorkspaceClient(token=user_token)   WorkspaceClient()   ← app SP
                           │                │
        postgres.generate_database_credential(endpoint)  ← minted per identity
                           │                │
        asyncpg.connect(user=<email|sp>, password=<token>)
                           │                │
                           ▼                ▼
        INSERT … VALUES (…, current_user)   →  db_actor column
```

The Postgres host/endpoint is the same for both paths; only the **identity that
mints the credential and connects** differs. Connections are short-lived (opened
per request) — correct for OBO, since a pooled connection would otherwise carry
one identity across users.

Built on a PG17 Lakebase Autoscaling project (configurable), in an `obo_demo` schema. The OBO token pattern is 
`WorkspaceClient(token=<X-Forwarded-Access-Token>, auth_type="pat")`; the Lakebase
connection uses the v2 `postgres` SDK
(`postgres.generate_database_credential(endpoint=…)` → asyncpg).

## Features

### On-behalf-of writes
The toggle selects the identity for **both writes and reads**. Under OBO the row's
`db_actor` is the real end user; under SP it's the app service principal.

### Row-Level Security
`obo_demo.obo_writes` has RLS **enabled and FORCED** with policy
`obo_writes_isolation`:

```sql
USING (db_actor = current_user)  WITH CHECK (db_actor = current_user)
```

Each identity sees and writes only its own rows. The toggle drives reads too
(`/api/records?mode=`), so the list always reflects what the selected identity can
see. `FORCE` makes even the table owner subject to the policy.

**Demo tip:** toggle to **SP** to show isolation cleanly. The app SP has no
`BYPASSRLS`, so reading as SP returns only the SP's rows and OBO-written rows
disappear. (Verified: `mode=sp` → only `db_actor=<sp>` rows; `mode=obo` as an
admin → all rows.)

**Caveat — `BYPASSRLS`.** A Lakebase project-owner / admin role carries the
Postgres `BYPASSRLS` attribute and always skips RLS, so an admin sees every row in
the browser. This is expected Postgres behavior, not a policy gap — a
non-privileged role (`bypassrls=false`) sees only its own rows. The app surfaces a
banner when the viewer has `BYPASSRLS`. To demo end-user isolation live, drive the
app as a non-admin Databricks user.

### Audit (Audit tab)
- **Row-level change audit** (`obo_demo.row_audit`, via the `obo_writes_audit`
  trigger): INSERT / UPDATE / DELETE with `db_actor`, timestamp, and a
  before → after diff (changed fields only for UPDATE).
- **DDL audit** (`obo_demo.ddl_audit`, via two event triggers):
  - `obo_ddl_audit` on `ddl_command_end` → `log_ddl()` (CREATE/ALTER)
  - `obo_ddl_drop` on `sql_drop` → `log_drop()` (DROP)

  Each logs **one row per statement** with `command_tag`, affected `objects`, and
  the **verbatim SQL** via `current_query()` — plus `db_actor` / `session_role` /
  `event_time`. `pg_event_trigger_ddl_commands()` does not expose raw SQL, so
  `current_query()` is the key. The functions filter to `schema_name = 'obo_demo'`
  (event triggers are database-wide on the shared instance) and skip the audit's
  own infra.

Audit notes:
- `current_query()` returns the whole submitted query string (coarse for
  multi-statement batches) and the outer call for DDL generated inside
  functions / `DO` blocks.
- Lakebase ships built-in `public.on_create_*` event triggers that auto-grant
  privileges on new objects — these cause the implicit `GRANT` entries; the
  `schema_name` / `object_identity` filter keeps them out of the audit.
- For platform-level "who connected", use Databricks `system.access.audit`
  (`postgres` / `databaseInstances` → `generateDatabaseCredential`,
  `changeDatabaseInstanceAcl`, …). Postgres server logs are not reachable on
  managed Lakebase (`logging_collector=off`; only `databricks_superuser` can read
  log files).

## Repository layout
- `app/app.py` — FastAPI app + tabbed UI. **Write & RLS** tab: SP/OBO toggle and
  the RLS-filtered rows. **Audit** tab: row-level change audit (`/api/row-audit`)
  and DDL audit (`/api/ddl-audit`).
- `app/lakebase.py` — SP vs OBO connection helpers (v2 `postgres` API).
- `app/app.yaml` — Databricks App command (uvicorn on `:8000`).
- `app/requirements.txt` — runtime deps (fastapi, uvicorn, asyncpg, databricks-sdk).
- `scripts/setup.py` — creates `obo_demo.obo_writes`, grants, the RLS policy, the
  row-level change audit (`row_audit` + the `obo_writes_audit` trigger), and the
  DDL-audit table + event triggers (idempotent). When `OBO_APP_SP` is set it also
  provisions the app SP's Postgres login role (checkpoint 2 below).
- `databricks.yml` — DAB: bootstrap job + app, `user_api_scopes: [postgres]`.

## Prerequisites
- Databricks CLI authenticated to the target workspace.
- A Lakebase Autoscaling project (default `lakebase-demo`, PG17).
- Workspace setting **user authorization (on-behalf-of)** enabled for the org.

## Deploy

```bash
# 0. Authenticate
databricks auth login --profile my-workspace

# 1. Deploy the bundle (job + app) and provision the table/RLS/audit
databricks bundle deploy -t dev -p my-workspace
databricks bundle run bootstrap_obo_lakebase -t dev -p my-workspace

# 2. Start the app
databricks bundle run obo-lakebase-writer-app -t dev -p my-workspace
```

## Configuration
Set on the app resource in `databricks.yml` (env vars consumed by `app/lakebase.py`):

| Variable | Default |
|---|---|
| `OBO_LAKEBASE_INSTANCE` | `lakebase-demo` |
| `OBO_LAKEBASE_DATABASE` | `databricks_postgres` |
| `OBO_LAKEBASE_SCHEMA` | `obo_demo` |
| `OBO_LAKEBASE_TABLE` | `obo_writes` |

`user_api_scopes: [postgres]` is required (see below).

## Known checkpoints
1. **OBO scope.** Lakebase credential generation requires the `postgres` scope on
   the forwarded user token. A `sql`-only token fails with
   `Provided OAuth token does not have required scopes: postgres`. The app declares
   `user_api_scopes: [postgres]`. Changing the scope requires a redeploy **and** the
   user to re-authorize (reload / fresh login) so the proxy mints a token with the
   new scope.
2. **App SP Postgres role.** The SP path needs a Postgres login role for the app's
   service principal on branch `production`, else the connect fails with
   `password authentication failed for user '<sp-client-id>'`. Set `OBO_APP_SP` to
   the app SP's client id and `setup.py` provisions this role for you (and grants
   it on the table). To do it by hand, use the v2 postgres roles API —
   `postgres_role` must equal the SP's client id, and `role_id` must start with a
   letter:
   ```python
   from databricks.sdk.service.postgres import (
       Role, RoleRoleSpec, RoleIdentityType, RoleAuthMethod)
   ws.postgres.create_role(
       parent="projects/lakebase-demo/branches/production",
       role_id="sp-obo-lakebase-writer",            # API id (letter-leading)
       role=Role(spec=RoleRoleSpec(
           postgres_role="<app-sp-client-id>",      # = pg_roles.rolname
           identity_type=RoleIdentityType.SERVICE_PRINCIPAL,
           auth_method=RoleAuthMethod.LAKEBASE_OAUTH_V1)))
   ```
   PUBLIC already holds SELECT/INSERT, so once the role exists (`rolcanlogin=t`) the
   SP write works.
