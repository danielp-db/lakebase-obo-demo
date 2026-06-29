"""Lakebase connection helpers for the OBO Writer demo.

Two auth paths, one Postgres table:

- **SP path**   — connect as the app's own service principal.
                  `WorkspaceClient()` (app SP) mints the Lakebase credential.
- **OBO path**  — connect on behalf of the signed-in user.
                  `WorkspaceClient(token=<X-Forwarded-Access-Token>)` mints the
                  credential, so Postgres authenticates as the *user's* role.

The same INSERT runs in both cases. Postgres fills `db_actor` from
`current_user`, so the row itself proves which identity did the write.

Target instance is a PG17 Lakebase Autoscaling project (configurable via
OBO_LAKEBASE_INSTANCE) — see the v2 `postgres` SDK API.
"""
from __future__ import annotations

import os

import asyncpg
from databricks.sdk import WorkspaceClient

INSTANCE = os.getenv("OBO_LAKEBASE_INSTANCE", "lakebase-demo")
DATABASE = os.getenv("OBO_LAKEBASE_DATABASE", "databricks_postgres")
SCHEMA = os.getenv("OBO_LAKEBASE_SCHEMA", "obo_demo")
TABLE = os.getenv("OBO_LAKEBASE_TABLE", "obo_writes")

# v2 postgres (Autoscaling) endpoint path: project → branch → endpoint
ENDPOINT = f"projects/{INSTANCE}/branches/production/endpoints/primary"

_app_ws: WorkspaceClient | None = None
_host: str | None = None


def app_ws() -> WorkspaceClient:
    """App service-principal client (lazy — env is present in Databricks Apps)."""
    global _app_ws
    if _app_ws is None:
        _app_ws = WorkspaceClient()
    return _app_ws


def _resolve_host() -> str:
    """The Postgres host is the same for every identity; resolve once."""
    global _host
    if _host is None:
        ep = app_ws().postgres.get_endpoint(name=ENDPOINT)
        _host = ep.status.hosts.host
    return _host


async def connect(ws: WorkspaceClient) -> tuple[asyncpg.Connection, str]:
    """Open a short-lived Postgres connection authenticated as `ws`'s identity.

    Returns (connection, databricks_identity). The Databricks identity is the
    role name Postgres will see — the user's email for OBO, the SP for the
    SP path.
    """
    host = _resolve_host()
    identity = (ws.current_user.me().user_name or "").strip()
    if not identity:
        raise RuntimeError("Could not resolve the Databricks identity for this connection")
    cred = ws.postgres.generate_database_credential(endpoint=ENDPOINT)
    conn = await asyncpg.connect(
        host=host,
        port=5432,
        user=identity,
        password=cred.token,
        database=DATABASE,
        ssl="require",
    )
    return conn, identity
