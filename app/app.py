"""[OBO] Lakebase Writer — a Databricks App that writes to Lakebase.

Same INSERT, two identities:
  • SP   — runs as the app service principal
  • OBO  — runs on behalf of the signed-in user (X-Forwarded-Access-Token)

Each row records `db_actor` = Postgres `current_user`, so the table itself
shows which Databricks identity performed the write.
"""
from __future__ import annotations

import base64
import json
from typing import Optional

from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel
from databricks.sdk import WorkspaceClient

import lakebase

app = FastAPI(title="OBO Lakebase Writer")


class WriteIn(BaseModel):
    note: str
    mode: str  # "obo" | "sp"


def _user_ws(token: Optional[str]) -> WorkspaceClient:
    if not token:
        raise HTTPException(
            status_code=401,
            detail=(
                "No X-Forwarded-Access-Token on the request. OBO requires user "
                "authorization (user_api_scopes) to be enabled on the app."
            ),
        )
    # auth_type='pat' forwards the user's bearer token verbatim, bypassing SP creds.
    return WorkspaceClient(token=token, auth_type="pat")


def _decode_token_scopes(token: Optional[str]) -> Optional[str]:
    """Decode the JWT payload (no verification) and return its `scope` claim.

    Used only to diagnose which scopes the forwarded user token actually carries.
    """
    if not token or token.count(".") != 2:
        return None
    try:
        payload = token.split(".")[1]
        payload += "=" * (-len(payload) % 4)  # pad base64url
        claims = json.loads(base64.urlsafe_b64decode(payload))
        return claims.get("scope") or claims.get("scp")
    except Exception:
        return None


@app.get("/api/whoami")
async def whoami(
    x_forwarded_email: Optional[str] = Header(None),
    x_forwarded_access_token: Optional[str] = Header(None),
):
    return {
        "app_user": x_forwarded_email,
        "app_sp": lakebase.app_ws().current_user.me().user_name,
        "obo_available": bool(x_forwarded_access_token),
        "token_scopes": _decode_token_scopes(x_forwarded_access_token),
        "instance": lakebase.INSTANCE,
        "table": f"{lakebase.SCHEMA}.{lakebase.TABLE}",
    }


@app.post("/api/write")
async def write(
    body: WriteIn,
    x_forwarded_email: Optional[str] = Header(None),
    x_forwarded_access_token: Optional[str] = Header(None),
):
    if body.mode == "obo":
        ws = _user_ws(x_forwarded_access_token)
    elif body.mode == "sp":
        ws = lakebase.app_ws()
    else:
        raise HTTPException(status_code=400, detail="mode must be 'obo' or 'sp'")

    try:
        conn, identity = await lakebase.connect(ws)
    except Exception as e:  # surface auth/role failures cleanly in the UI
        raise HTTPException(status_code=502, detail=f"Lakebase connect failed: {e}")

    try:
        row = await conn.fetchrow(
            f"""
            INSERT INTO {lakebase.SCHEMA}.{lakebase.TABLE}
                (note, auth_mode, app_user, db_actor)
            VALUES ($1, $2, $3, current_user)
            RETURNING id, note, auth_mode, app_user, db_actor, created_at
            """,
            body.note,
            body.mode,
            x_forwarded_email,
        )
    except Exception as e:
        raise HTTPException(status_code=502, detail=f"INSERT failed: {e}")
    finally:
        await conn.close()

    return {"connected_identity": identity, "row": dict(row)}


@app.get("/api/records")
async def records(
    mode: str = "obo",
    x_forwarded_access_token: Optional[str] = Header(None),
):
    # Read with the SAME identity as the selected mode, so the list reflects
    # exactly what that identity can see under Row-Level Security: as the user
    # (OBO) or as the app service principal (SP).
    if mode == "sp":
        ws = lakebase.app_ws()
    elif mode == "obo":
        ws = _user_ws(x_forwarded_access_token)
    else:
        raise HTTPException(status_code=400, detail="mode must be 'obo' or 'sp'")
    conn, viewer = await lakebase.connect(ws)
    try:
        bypass = await conn.fetchval(
            "SELECT rolbypassrls FROM pg_roles WHERE rolname = current_user"
        )
        rows = await conn.fetch(
            f"""
            SELECT id, note, auth_mode, app_user, db_actor, created_at
            FROM {lakebase.SCHEMA}.{lakebase.TABLE}
            ORDER BY id DESC
            LIMIT 50
            """
        )
    finally:
        await conn.close()
    return {"rows": [dict(r) for r in rows], "viewer": viewer, "bypassrls": bool(bypass)}


@app.get("/api/ddl-audit")
async def ddl_audit():
    # Governance view — read as the app SP (ddl_audit is not RLS-protected;
    # SELECT is granted to PUBLIC). Shows who ran which DDL, with full text.
    conn, _ = await lakebase.connect(lakebase.app_ws())
    try:
        rows = await conn.fetch(
            f"""
            SELECT id, event_time, db_actor, command_tag, objects, statement_text
            FROM {lakebase.SCHEMA}.ddl_audit
            ORDER BY id DESC
            LIMIT 25
            """
        )
    finally:
        await conn.close()
    return {"rows": [dict(r) for r in rows]}


@app.get("/api/row-audit")
async def row_audit():
    # Row-level change audit (INSERT/UPDATE/DELETE on obo_writes), fed by the
    # obo_writes_audit trigger. Not RLS-protected; read as the app SP.
    conn, _ = await lakebase.connect(lakebase.app_ws())
    try:
        rows = await conn.fetch(
            f"""
            SELECT id, event_time, db_actor, action, table_name, row_pk, before, after
            FROM {lakebase.SCHEMA}.row_audit
            ORDER BY id DESC
            LIMIT 25
            """
        )
    finally:
        await conn.close()
    out = []
    for r in rows:
        d = dict(r)
        for k in ("before", "after"):  # jsonb arrives as text; parse to objects
            if isinstance(d.get(k), str):
                try:
                    d[k] = json.loads(d[k])
                except Exception:
                    pass
        out.append(d)
    return {"rows": out}


@app.get("/", response_class=HTMLResponse)
async def index():
    return _HTML


_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>OBO Lakebase Writer</title>
<style>
  :root { --orange:#FF3621; --ink:#1B3139; --muted:#5A6E74; --line:#E3E8EA; --bg:#F6F8F9; }
  * { box-sizing:border-box; }
  body { margin:0; font:15px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;
         color:var(--ink); background:var(--bg); }
  header { background:var(--ink); color:#fff; padding:20px 28px; }
  header h1 { margin:0; font-size:18px; font-weight:600; }
  header p { margin:4px 0 0; color:#A9BAC0; font-size:13px; }
  main { max-width:920px; margin:24px auto; padding:0 20px; }
  .card { background:#fff; border:1px solid var(--line); border-radius:10px; padding:20px 22px; margin-bottom:18px; }
  .who { display:flex; gap:24px; flex-wrap:wrap; font-size:13px; color:var(--muted); }
  .who b { color:var(--ink); font-weight:600; }
  .seg { display:inline-flex; border:1px solid var(--line); border-radius:8px; overflow:hidden; margin:6px 0 14px; }
  .seg button { border:0; background:#fff; padding:10px 18px; cursor:pointer; font-size:14px; color:var(--muted); }
  .seg button.on { background:var(--orange); color:#fff; font-weight:600; }
  label { font-size:13px; color:var(--muted); display:block; margin-bottom:6px; }
  input[type=text] { width:100%; padding:10px 12px; border:1px solid var(--line); border-radius:8px; font-size:14px; }
  .go { margin-top:14px; background:var(--ink); color:#fff; border:0; border-radius:8px; padding:11px 20px;
        font-size:14px; cursor:pointer; font-weight:600; }
  .go:hover { background:#0f2026; }
  .result { margin-top:16px; padding:14px 16px; border-radius:8px; font-size:13px; display:none; }
  .result.ok { background:#EEF7F0; border:1px solid #BBE2C6; }
  .result.err { background:#FDEEEC; border:1px solid #F5C2BA; color:#8A1C0E; }
  .result code { background:rgba(0,0,0,.06); padding:1px 6px; border-radius:4px; }
  table { width:100%; border-collapse:collapse; font-size:13px; }
  th,td { text-align:left; padding:8px 10px; border-bottom:1px solid var(--line); }
  th { color:var(--muted); font-weight:600; }
  td.actor { font-weight:600; }
  td code { white-space:pre-wrap; word-break:break-word; font-size:12px; background:rgba(0,0,0,.05); padding:1px 5px; border-radius:4px; }
  .pill { font-size:11px; padding:2px 8px; border-radius:20px; font-weight:600; }
  .pill.obo { background:#FFE9E6; color:var(--orange); }
  .pill.sp  { background:#E7EEF0; color:var(--muted); }
  .row { display:flex; justify-content:space-between; align-items:center; margin-bottom:12px; }
  .refresh { background:#fff; border:1px solid var(--line); border-radius:8px; padding:7px 14px; cursor:pointer; font-size:13px; }
  h2 { font-size:15px; margin:0; }
  .tabs { display:flex; gap:4px; border-bottom:2px solid var(--line); margin-bottom:18px; }
  .tabs button { border:0; background:none; padding:10px 18px; cursor:pointer; font-size:14px; font-weight:600;
                 color:var(--muted); border-bottom:2px solid transparent; margin-bottom:-2px; }
  .tabs button.on { color:var(--orange); border-bottom-color:var(--orange); }
  .pane { display:none; }
  .pane.on { display:block; }
  .pill.INSERT { background:#EEF7F0; color:#1B7F3B; }
  .pill.UPDATE { background:#FFF4E0; color:#9A6700; }
  .pill.DELETE { background:#FDEEEC; color:#8A1C0E; }
</style>
</head>
<body>
<header>
  <h1>OBO Lakebase Writer</h1>
  <p>The toggle selects the identity for <b>both writes and reads</b> — the app service principal vs. on behalf of you. Watch the <b>db_actor</b> column.</p>
  <p style="color:#FFB4A8;">Row-Level Security is on (<code>db_actor = current_user</code>). The list reads as the selected identity, so toggling changes which rows you can see. Rows written by other identities stay hidden.</p>
</header>
<main>
  <div class="card">
    <div class="who" id="who">loading identity…</div>
  </div>

  <div class="tabs" id="tabs">
    <button data-tab="main" class="on">Write &amp; RLS</button>
    <button data-tab="audit">Audit</button>
  </div>

  <div class="pane on" id="pane-main">
    <div class="card">
      <label>Identity (drives writes &amp; reads)</label>
      <div class="seg" id="seg">
        <button data-mode="obo" class="on">On behalf of me (OBO)</button>
        <button data-mode="sp">App service principal</button>
      </div>
      <label for="note">Note to write</label>
      <input id="note" type="text" placeholder="e.g. updated subscriber plan" value="hello from the OBO demo"/>
      <button class="go" id="go">Write record</button>
      <div class="result" id="result"></div>
    </div>

    <div class="card">
      <div class="row">
        <h2>Rows visible to the selected identity (RLS: db_actor = current_user)</h2>
        <button class="refresh" id="refresh">Refresh</button>
      </div>
      <div id="rlsnote" class="result" style="display:none;margin-top:0;margin-bottom:12px;"></div>
      <table>
        <thead><tr><th>id</th><th>note</th><th>mode</th><th>app_user (clicked)</th><th>db_actor (Postgres current_user)</th><th>created</th></tr></thead>
        <tbody id="rows"><tr><td colspan="6">—</td></tr></tbody>
      </table>
    </div>
  </div>

  <div class="pane" id="pane-audit">
    <div class="card">
      <div class="row">
        <h2>Row-level change audit — INSERT / UPDATE / DELETE</h2>
        <button class="refresh" id="refreshRow">Refresh</button>
      </div>
      <p style="font-size:13px;color:var(--muted);margin:0 0 10px;">Captured by the <code>obo_writes_audit</code> trigger. <code>db_actor</code> is the identity that made the change. Newest first.</p>
      <table>
        <thead><tr><th>when</th><th>db_actor</th><th>action</th><th>row</th><th>before → after</th></tr></thead>
        <tbody id="rowaudit"><tr><td colspan="5">—</td></tr></tbody>
      </table>
    </div>

    <div class="card">
      <div class="row">
        <h2>DDL audit — who ran what (full statement)</h2>
        <button class="refresh" id="refreshDdl">Refresh</button>
      </div>
      <p style="font-size:13px;color:var(--muted);margin:0 0 10px;">Captured by event triggers on <code>obo_demo</code> via <code>current_query()</code>. Newest first.</p>
      <table>
        <thead><tr><th>when</th><th>db_actor</th><th>command</th><th>statement</th></tr></thead>
        <tbody id="ddl"><tr><td colspan="4">—</td></tr></tbody>
      </table>
    </div>
  </div>
</main>
<script>
let mode = "obo";
const $ = (id) => document.getElementById(id);

document.querySelectorAll("#seg button").forEach(b => b.onclick = () => {
  mode = b.dataset.mode;
  document.querySelectorAll("#seg button").forEach(x => x.classList.toggle("on", x === b));
  loadRows();  // re-read with the newly selected identity's permissions
});

async function loadWho() {
  const r = await fetch("api/whoami"); const d = await r.json();
  $("who").innerHTML =
    `<div>Signed-in user: <b>${d.app_user || "(unknown)"}</b></div>` +
    `<div>App service principal: <b>${d.app_sp || "(unknown)"}</b></div>` +
    `<div>OBO token present: <b>${d.obo_available ? "yes" : "no"}</b></div>` +
    `<div>Target: <b>${d.table}</b> on <b>${d.instance}</b></div>`;
}

function pill(m){ return `<span class="pill ${m}">${m}</span>`; }

async function loadRows() {
  const note = $("rlsnote"); note.style.display = "block";
  const r = await fetch("api/records?mode=" + mode);
  if (!r.ok) {
    const e = await r.json().catch(() => ({}));
    note.className = "result err";
    note.innerHTML = `Reading as <b>${mode.toUpperCase()}</b> failed: ${e.detail || r.statusText}`;
    $("rows").innerHTML = `<tr><td colspan="6">—</td></tr>`;
    return;
  }
  const d = await r.json();
  if (d.bypassrls) {
    note.className = "result err";
    note.innerHTML = `Reading as <b>${mode.toUpperCase()}</b> (<code>${d.viewer}</code>). ` +
      `This role has <b>BYPASSRLS</b> (Lakebase admin/DBA), so it sees <b>all ${d.rows.length} rows</b>. ` +
      `A standard user sees only rows where <code>db_actor = themselves</code>.`;
  } else {
    note.className = "result ok";
    note.innerHTML = `Reading as <b>${mode.toUpperCase()}</b> (<code>${d.viewer}</code>). ` +
      `RLS active: showing only the <b>${d.rows.length}</b> row(s) where <code>db_actor = this identity</code>. ` +
      `Rows written by other identities are hidden.`;
  }
  if (!d.rows.length) { $("rows").innerHTML = `<tr><td colspan="6">no rows visible to this identity</td></tr>`; return; }
  $("rows").innerHTML = d.rows.map(x =>
    `<tr><td>${x.id}</td><td>${x.note}</td><td>${pill(x.auth_mode)}</td>` +
    `<td>${x.app_user || "—"}</td><td class="actor">${x.db_actor}</td>` +
    `<td>${new Date(x.created_at).toLocaleString()}</td></tr>`).join("");
}

$("go").onclick = async () => {
  const res = $("result"); res.style.display = "none";
  const note = $("note").value.trim() || "(empty)";
  const r = await fetch("api/write", {
    method: "POST", headers: {"Content-Type":"application/json"},
    body: JSON.stringify({ note, mode })
  });
  const d = await r.json();
  res.style.display = "block";
  if (r.ok) {
    res.className = "result ok";
    res.innerHTML = `Wrote row <code>#${d.row.id}</code> in <b>${mode.toUpperCase()}</b> mode. ` +
      `Postgres recorded <b>db_actor = <code>${d.row.db_actor}</code></b> ` +
      `(connected as <code>${d.connected_identity}</code>).`;
    loadRows();
  } else {
    res.className = "result err";
    res.innerHTML = `Error: ${d.detail || r.statusText}`;
  }
};

const esc = (s) => (s == null ? "" : String(s).replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;"));

async function loadDdl() {
  const r = await fetch("api/ddl-audit");
  if (!r.ok) { $("ddl").innerHTML = `<tr><td colspan="4">could not read ddl_audit</td></tr>`; return; }
  const d = await r.json();
  if (!d.rows.length) { $("ddl").innerHTML = `<tr><td colspan="4">no DDL recorded yet</td></tr>`; return; }
  $("ddl").innerHTML = d.rows.map(x =>
    `<tr><td>${new Date(x.event_time).toLocaleString()}</td>` +
    `<td class="actor">${esc(x.db_actor)}</td>` +
    `<td>${esc(x.command_tag) || "—"}</td>` +
    `<td><code>${esc(x.statement_text) || "(not captured)"}</code></td></tr>`).join("");
}

function diff(before, after) {
  if (before && !after) return `<code>deleted: ${esc(JSON.stringify(before))}</code>`;
  if (after && !before) return `<code>${esc(JSON.stringify(after))}</code>`;
  if (before && after) {  // UPDATE — show only changed keys
    const ch = Object.keys(after).filter(k => JSON.stringify(after[k]) !== JSON.stringify(before[k]))
      .map(k => `${k}: ${esc(JSON.stringify(before[k]))} → ${esc(JSON.stringify(after[k]))}`);
    return `<code>${ch.join("; ") || "(no field change)"}</code>`;
  }
  return "—";
}

async function loadRowAudit() {
  const r = await fetch("api/row-audit");
  if (!r.ok) { $("rowaudit").innerHTML = `<tr><td colspan="5">could not read row_audit</td></tr>`; return; }
  const d = await r.json();
  if (!d.rows.length) { $("rowaudit").innerHTML = `<tr><td colspan="5">no row changes recorded yet</td></tr>`; return; }
  $("rowaudit").innerHTML = d.rows.map(x =>
    `<tr><td>${new Date(x.event_time).toLocaleString()}</td>` +
    `<td class="actor">${esc(x.db_actor)}</td>` +
    `<td><span class="pill ${esc(x.action)}">${esc(x.action)}</span></td>` +
    `<td>${esc(x.table_name)} #${esc(x.row_pk)}</td>` +
    `<td>${diff(x.before, x.after)}</td></tr>`).join("");
}

// Tabs
document.querySelectorAll("#tabs button").forEach(b => b.onclick = () => {
  const t = b.dataset.tab;
  document.querySelectorAll("#tabs button").forEach(x => x.classList.toggle("on", x === b));
  $("pane-main").classList.toggle("on", t === "main");
  $("pane-audit").classList.toggle("on", t === "audit");
  if (t === "audit") { loadRowAudit(); loadDdl(); }  // refresh audit on entry
});

$("refresh").onclick = loadRows;
$("refreshDdl").onclick = loadDdl;
$("refreshRow").onclick = loadRowAudit;
loadWho(); loadRows();
</script>
</body>
</html>
"""
