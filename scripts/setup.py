"""One-time setup for the [OBO] Lakebase Writer demo.

Creates `obo_demo.obo_writes` inside a PG17 Lakebase Autoscaling project
(set OBO_LAKEBASE_INSTANCE) and grants SELECT/INSERT to PUBLIC so that both
the signed-in user (OBO) and the app service principal can write — once their
Databricks identities have a Postgres role on the branch.

Runs as the deploying user (the table owner). Idempotent — safe to re-run.

Run via the bundle:  databricks bundle run bootstrap_obo_lakebase -t dev
Or locally:          uv run python scripts/setup.py
"""
from __future__ import annotations

import asyncio
import os

import asyncpg
from databricks.sdk import WorkspaceClient

INSTANCE = os.getenv("OBO_LAKEBASE_INSTANCE", "lakebase-demo")
DATABASE = os.getenv("OBO_LAKEBASE_DATABASE", "databricks_postgres")
SCHEMA = os.getenv("OBO_LAKEBASE_SCHEMA", "obo_demo")
TABLE = os.getenv("OBO_LAKEBASE_TABLE", "obo_writes")
# Optional: app service principal (client id) to provision a Postgres login role
# for, so the SP write path works. PUBLIC already holds SELECT/INSERT, but the SP
# still needs a login role on the branch. Leave unset to skip (OBO path is
# unaffected). OBO_APP_SP_ROLE_ID is the API-side role id (must start with a letter).
APP_SP = os.getenv("OBO_APP_SP")
APP_SP_ROLE_ID = os.getenv("OBO_APP_SP_ROLE_ID", "sp-obo-lakebase-writer")

ENDPOINT = f"projects/{INSTANCE}/branches/production/endpoints/primary"

DDL_SCHEMA = f"CREATE SCHEMA IF NOT EXISTS {SCHEMA}"
DDL_TABLE = f"""
CREATE TABLE IF NOT EXISTS {SCHEMA}.{TABLE} (
    id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    note        TEXT NOT NULL,
    auth_mode   TEXT NOT NULL,          -- 'obo' | 'sp'
    app_user    TEXT,                   -- X-Forwarded-Email (who clicked)
    db_actor    TEXT NOT NULL,          -- Postgres current_user (proves identity)
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
)
"""
GRANTS = [
    f"GRANT USAGE ON SCHEMA {SCHEMA} TO PUBLIC",
    f"GRANT SELECT, INSERT ON {SCHEMA}.{TABLE} TO PUBLIC",
]

# Row-Level Security: every identity may only see/write rows where it is the
# db_actor. FORCE applies the policy to the table owner too — without it the
# owner (the deploying user) would bypass RLS and see every row.
POLICY = f"{TABLE}_isolation"
DDL_RLS = [
    f"ALTER TABLE {SCHEMA}.{TABLE} ENABLE ROW LEVEL SECURITY",
    f"ALTER TABLE {SCHEMA}.{TABLE} FORCE ROW LEVEL SECURITY",
    f"DROP POLICY IF EXISTS {POLICY} ON {SCHEMA}.{TABLE}",
    f"""CREATE POLICY {POLICY} ON {SCHEMA}.{TABLE}
        USING (db_actor = current_user)
        WITH CHECK (db_actor = current_user)""",
]

# Row-level change audit: every INSERT/UPDATE/DELETE on obo_writes is recorded
# in row_audit by the obo_writes_audit row trigger, with the acting identity
# (current_user) and a before/after snapshot as jsonb. Created BEFORE the DDL
# event triggers below so this infra doesn't show up in the DDL audit itself.
# SECURITY INVOKER (default) keeps db_actor = the real actor; row_audit has
# PUBLIC INSERT so any identity's writes can be logged, and PUBLIC SELECT so the
# app SP can surface the log in the UI. row_audit has no RLS (it is the audit).
DDL_ROW_AUDIT = [
    f"""CREATE TABLE IF NOT EXISTS {SCHEMA}.row_audit (
        id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
        event_time  TIMESTAMPTZ NOT NULL DEFAULT now(),
        db_actor    TEXT NOT NULL DEFAULT current_user,   -- who made the change
        action      TEXT NOT NULL,                        -- INSERT | UPDATE | DELETE
        table_name  TEXT NOT NULL,
        row_pk      TEXT,                                 -- affected row id
        before      JSONB,                                -- pre-image (UPDATE/DELETE)
        after       JSONB                                 -- post-image (INSERT/UPDATE)
    )""",
    f"GRANT SELECT, INSERT ON {SCHEMA}.row_audit TO PUBLIC",
    f"""CREATE OR REPLACE FUNCTION {SCHEMA}.audit_row_change() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
          IF (TG_OP = 'INSERT') THEN
            INSERT INTO {SCHEMA}.row_audit (action, table_name, row_pk, before, after)
            VALUES ('INSERT', TG_TABLE_NAME, NEW.id::text, NULL, to_jsonb(NEW));
            RETURN NEW;
          ELSIF (TG_OP = 'UPDATE') THEN
            INSERT INTO {SCHEMA}.row_audit (action, table_name, row_pk, before, after)
            VALUES ('UPDATE', TG_TABLE_NAME, NEW.id::text, to_jsonb(OLD), to_jsonb(NEW));
            RETURN NEW;
          ELSIF (TG_OP = 'DELETE') THEN
            INSERT INTO {SCHEMA}.row_audit (action, table_name, row_pk, before, after)
            VALUES ('DELETE', TG_TABLE_NAME, OLD.id::text, to_jsonb(OLD), NULL);
            RETURN OLD;
          END IF;
          RETURN NULL;
        END $$""",
    f"DROP TRIGGER IF EXISTS {TABLE}_audit ON {SCHEMA}.{TABLE}",
    f"""CREATE TRIGGER {TABLE}_audit
        AFTER INSERT OR UPDATE OR DELETE ON {SCHEMA}.{TABLE}
        FOR EACH ROW EXECUTE FUNCTION {SCHEMA}.audit_row_change()""",
]

# DDL audit: capture every CREATE/ALTER/DROP in this schema with the FULL
# statement text. command_tag (tg_tag) is the "what kind"; current_query() is
# the verbatim sentence; db_actor/session_role + event_time are the who/when.
# Logging once per statement (not per row of pg_event_trigger_ddl_commands)
# avoids implicit-GRANT duplicates. Event triggers are database-wide, so each
# function filters to schema_name = 'obo_demo' and skips the audit's own infra.
# SECURITY INVOKER (default) + PUBLIC INSERT keeps db_actor = the real actor;
# for tamper-resistance switch to SECURITY DEFINER and record session_user.
DDL_AUDIT = [
    f"""CREATE TABLE IF NOT EXISTS {SCHEMA}.ddl_audit (
        id             BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
        event_time     TIMESTAMPTZ NOT NULL DEFAULT now(),
        db_actor       TEXT NOT NULL DEFAULT current_user,   -- effective role (OBO user)
        session_role   TEXT NOT NULL DEFAULT session_user,   -- login role (differs under SET ROLE)
        command_tag    TEXT,                                 -- e.g. ALTER TABLE
        objects        TEXT,                                 -- affected object identities
        statement_text TEXT                                  -- full SQL via current_query()
    )""",
    # Backfill columns if a ddl_audit table already exists from a prior/manual run.
    f"ALTER TABLE {SCHEMA}.ddl_audit ADD COLUMN IF NOT EXISTS objects TEXT",
    f"ALTER TABLE {SCHEMA}.ddl_audit ADD COLUMN IF NOT EXISTS statement_text TEXT",
    f"ALTER TABLE {SCHEMA}.ddl_audit ADD COLUMN IF NOT EXISTS session_role TEXT",
    f"GRANT SELECT, INSERT ON {SCHEMA}.ddl_audit TO PUBLIC",
    # CREATE / ALTER  (ddl_command_end)
    f"""CREATE OR REPLACE FUNCTION {SCHEMA}.log_ddl() RETURNS event_trigger
        LANGUAGE plpgsql AS $$
        DECLARE objs text;
        BEGIN
          SELECT string_agg(DISTINCT object_identity, ', ')
            INTO objs
          FROM pg_event_trigger_ddl_commands()
          WHERE schema_name = '{SCHEMA}'
            AND object_identity NOT LIKE '{SCHEMA}.ddl_audit%'
            AND object_identity NOT LIKE '{SCHEMA}.row\\_audit%'
            AND object_identity NOT LIKE '{SCHEMA}.log\\_%'
            AND object_identity NOT LIKE '{SCHEMA}.audit\\_row\\_change%';
          IF objs IS NOT NULL THEN
            INSERT INTO {SCHEMA}.ddl_audit (command_tag, objects, statement_text)
            VALUES (tg_tag, objs, current_query());
          END IF;
        EXCEPTION WHEN others THEN NULL;   -- never let auditing block DDL
        END $$""",
    # DROP  (sql_drop — ddl_command_end can't see dropped objects)
    f"""CREATE OR REPLACE FUNCTION {SCHEMA}.log_drop() RETURNS event_trigger
        LANGUAGE plpgsql AS $$
        DECLARE objs text;
        BEGIN
          SELECT string_agg(format('%s %s', object_type, object_identity), ', ')
            INTO objs
          FROM pg_event_trigger_dropped_objects()
          WHERE schema_name = '{SCHEMA}';
          IF objs IS NOT NULL THEN
            INSERT INTO {SCHEMA}.ddl_audit (command_tag, objects, statement_text)
            VALUES (tg_tag, objs, current_query());
          END IF;
        EXCEPTION WHEN others THEN NULL;
        END $$""",
    "DROP EVENT TRIGGER IF EXISTS obo_ddl_audit",
    f"CREATE EVENT TRIGGER obo_ddl_audit ON ddl_command_end EXECUTE FUNCTION {SCHEMA}.log_ddl()",
    "DROP EVENT TRIGGER IF EXISTS obo_ddl_drop",
    f"CREATE EVENT TRIGGER obo_ddl_drop ON sql_drop EXECUTE FUNCTION {SCHEMA}.log_drop()",
]


async def main() -> int:
    ws = WorkspaceClient()
    print(f"Workspace: {ws.config.host}")
    ep = ws.postgres.get_endpoint(name=ENDPOINT)
    host = ep.status.hosts.host
    me = ws.current_user.me().user_name
    cred = ws.postgres.generate_database_credential(endpoint=ENDPOINT)
    print(f"Connecting to {host} as {me} (db={DATABASE})")

    conn = await asyncpg.connect(
        host=host, port=5432, user=me, password=cred.token,
        database=DATABASE, ssl="require",
    )
    try:
        await conn.execute(DDL_SCHEMA)
        await conn.execute(DDL_TABLE)
        for g in GRANTS:
            await conn.execute(g)
        print(f"✔ {SCHEMA}.{TABLE} ready; SELECT/INSERT granted to PUBLIC")
        for d in DDL_RLS:
            await conn.execute(d)
        print(f"✔ RLS enabled+forced; policy {POLICY!r}: db_actor = current_user")
        for d in DDL_ROW_AUDIT:
            await conn.execute(d)
        print(f"✔ row-level change audit ready: {SCHEMA}.row_audit + "
              f"{TABLE}_audit trigger (INSERT/UPDATE/DELETE, before→after)")
        for d in DDL_AUDIT:
            await conn.execute(d)
        print(f"✔ DDL audit ready: {SCHEMA}.ddl_audit + event triggers "
              f"obo_ddl_audit (CREATE/ALTER) and obo_ddl_drop (DROP) — full statement text")

        if APP_SP:
            exists = await conn.fetchval(
                "SELECT 1 FROM pg_roles WHERE rolname = $1", APP_SP
            )
            if not exists:
                # Provision a Postgres login role for the app SP via the v2
                # postgres roles API. postgres_role must equal the SP client id
                # (= pg_roles.rolname); role_id is the API id and must start with
                # a letter. Best-effort: never let this block the rest of setup.
                try:
                    from databricks.sdk.service.postgres import (
                        Role, RoleRoleSpec, RoleIdentityType, RoleAuthMethod,
                    )
                    ws.postgres.create_role(
                        parent=f"projects/{INSTANCE}/branches/production",
                        role_id=APP_SP_ROLE_ID,
                        role=Role(spec=RoleRoleSpec(
                            postgres_role=APP_SP,
                            identity_type=RoleIdentityType.SERVICE_PRINCIPAL,
                            auth_method=RoleAuthMethod.LAKEBASE_OAUTH_V1,
                        )),
                    )
                    print(f"✔ created Postgres login role {APP_SP!r} "
                          f"(api id {APP_SP_ROLE_ID!r}) for the app SP")
                    exists = await conn.fetchval(
                        "SELECT 1 FROM pg_roles WHERE rolname = $1", APP_SP
                    )
                except Exception as e:  # AlreadyExists / API/version differences
                    print(f"⚠ could not auto-create the app SP role {APP_SP!r} "
                          f"({e}). Create it via the v2 postgres roles API, then "
                          f"re-run. OBO (user) path is unaffected.")
            if exists:
                await conn.execute(f'GRANT USAGE ON SCHEMA {SCHEMA} TO "{APP_SP}"')
                await conn.execute(
                    f'GRANT SELECT, INSERT ON {SCHEMA}.{TABLE} TO "{APP_SP}"'
                )
                print(f"✔ explicit grants to app SP role {APP_SP!r}")
    finally:
        await conn.close()

    print()
    print("=" * 68)
    print("✅ Setup complete.")
    print(f"   Lakebase:  projects/{INSTANCE} (PG17, Autoscaling)")
    print(f"   Table:     {DATABASE}.{SCHEMA}.{TABLE}")
    print("   Grants:    SELECT, INSERT → PUBLIC")
    print(f"   RLS:       FORCED — policy {POLICY} (db_actor = current_user)")
    print(f"   Row audit: {SCHEMA}.row_audit ({TABLE}_audit trigger, before→after)")
    print(f"   DDL audit: {SCHEMA}.ddl_audit (command_tag + objects + full statement_text)")
    return 0


def _run(coro) -> int:
    """Run from a CLI (no loop) or Databricks Jobs (running IPython loop)."""
    try:
        asyncio.get_running_loop()
        import nest_asyncio
        nest_asyncio.apply()
    except RuntimeError:
        pass
    return asyncio.run(coro)


_rc = _run(main())
if _rc:
    raise SystemExit(_rc)
