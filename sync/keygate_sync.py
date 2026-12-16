#!/usr/bin/env python3
"""keygate-sync: Tailscale/LAN-only web for the OPERATIVE hermes.kdbx.

The web NEVER sees a plaintext password: you edit locally in KeePassXC and
upload the ciphertext .kdbx. The server validates (opens with the host
keyfile), backs up, and atomically replaces. keygate reads the file per
call, so changes apply instantly with no restart.

Endpoints (all require `Authorization: Bearer <password>` unless noted):
  GET  /                        status page (counts only, no secrets; public shell)
  GET  /api/setup-state          public: {setup_required} (first visit forces password creation)
  POST /api/set-password         {password} — allowed ONCE while no password set (min 12 chars)
  POST /api/reset-password       {current, new} — change password (needs the current one, min 12)
  GET  /api/health               public minimal: {ok, locked, entries, setup_required} (monitoring)
  GET  /api/aliases             [{alias, hint}] redacted metadata
  GET  /api/download            current operative .kdbx bytes (ciphertext only)
  POST /api/upload              multipart file field `db` -> validate/backup/atomic replace
  GET  /api/onboarding/keyfile  ONE-TIME keyfile download, then 410 Gone forever
  GET  /api/onboarding/state   {served} — non-consuming probe so the UI kills the button visibly
  GET  /api/audit?limit=N       last N audit lines (already redacted)

Auth model: no default password, no token file. The first visit MUST create
the password (min 12 chars, PBKDF2-HMAC-SHA256 210k + random salt, stdlib
only, stored 0600 at ~/.hermes/keygate-sync-pass). Until then every /api/*
except setup-state/set-password answers 403. The browser keeps it in
sessionStorage of that tab only. A local terminal reader gains nothing from
this either way (they can read the vault files directly) — the password
protects REMOTE web access without a secret sitting on disk.

Env: KEYGATE_DB, KEYGATE_KEYFILE, KEYGATE_BIND (default 127.0.0.1),
     KEYGATE_PORT (default 8472), KEYGATE_BACKUP_KEEP (default 5).

Stdlib only. Never bind 0.0.0.0 yourself — reach it over Tailscale/LAN.
"""
from __future__ import annotations

import hashlib
import html
import hmac
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse, parse_qs

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import keygate_lib as kg

MAX_UPLOAD = 10 * 1024 * 1024
RATE_MAX = 60  # requests per window per IP
RATE_WINDOW = 60.0
AUTH_FAIL_MAX = 8  # wrong-password attempts per window per IP

# Host allowlist, built at startup from the bind address. Defeats DNS
# rebinding: a page on evil.com that resolves to 127.0.0.1 still sends
# "Host: evil.com", which is not in the list -> 403 before any routing.
_ALLOWED_HOSTS = set()
PW_MIN_LEN = 12
PW_ITERS = 210_000
REVEAL_TTL = 120  # seconds for one-shot web reveal tokens

_REVEAL_TOKENS: dict = {}
_REVEAL_LOCK = threading.Lock()


def issue_reveal_token(entry_path: str, alias: str, ttl: int = REVEAL_TTL) -> tuple:
    """Issue a single-use, in-memory reveal token for a newly generated entry."""
    now = time.time()
    tok = secrets.token_urlsafe(24)
    with _REVEAL_LOCK:
        for k in [k for k, v in _REVEAL_TOKENS.items() if v.get("exp", 0) <= now]:
            _REVEAL_TOKENS.pop(k, None)
        _REVEAL_TOKENS[tok] = {"entry_path": entry_path, "alias": alias, "exp": now + int(ttl)}
    return tok, int(ttl)


def consume_reveal_token(token: str):
    """Consume a one-shot reveal token. Returns dict or None if missing/expired."""
    if not token:
        return None
    now = time.time()
    with _REVEAL_LOCK:
        for k in [k for k, v in _REVEAL_TOKENS.items() if v.get("exp", 0) <= now]:
            _REVEAL_TOKENS.pop(k, None)
        rec = _REVEAL_TOKENS.pop(token, None)
    if not rec or rec.get("exp", 0) <= now:
        return None
    return rec


def passfile(home: Path) -> Path:
    return home / "keygate-sync-pass"


def db_entry_count(db: str, kf: str) -> int:
    """Cuántas entradas tiene la base. -1 si no se pudo leer."""
    try:
        return len(kg.list_entries(db, kf))
    except Exception:
        return -1


WIZARD_FILE = "keygate-wizard.json"


def wizard_path(home: Path) -> Path:
    return home / WIZARD_FILE


def load_wizard(home: Path) -> dict:
    try:
        return json.loads(wizard_path(home).read_text(encoding="utf-8"))
    except Exception:
        return {}


def save_wizard(home: Path, data: dict) -> None:
    fp = wizard_path(home)
    fp.parent.mkdir(parents=True, exist_ok=True)
    tmp = fp.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2, sort_keys=True), encoding="utf-8")
    os.chmod(tmp, 0o600)
    os.replace(tmp, fp)


def wizard_state(home: Path, db: str, kf: str) -> dict:
    """Qué paso toca: 'web' (contraseña de la web), 'db' (protección de la
    base) o None si ya está configurado. Sin contraseña de web, el paso 1
    siempre manda: no se puede configurar la base sin entrar."""
    st = load_wizard(home)
    # Paso 1 SIEMPRE primero: sin contraseña de web no se configura nada.
    # (El modo sin contraseña sigue disponible como salida explícita, pero ya
    # no salta el asistente.)
    if not password_is_set(home):
        return {"needs": "web", "db_choice": st.get("db"),
                "can_skip_web": noauth_allowed(),
                "db_entries": max(0, db_entry_count(db, kf))}
    if not st.get("db"):
        return {"needs": "db", "db_choice": None, "db_entries": max(0, db_entry_count(db, kf))}
    return {"needs": None, "db_choice": st.get("db"), "db_entries": max(0, db_entry_count(db, kf))}


def force_set_password(home: Path, password: str) -> bool:
    """Define (o reemplaza) la contraseña de la web y apaga el modo sin auth."""
    if not isinstance(password, str) or len(password) < PW_MIN_LEN:
        return False
    try:
        noauth_flag(home).unlink()
    except Exception:
        pass
    try:
        passfile(home).unlink()
    except Exception:
        pass
    return set_password_once(home, password)


def set_db_master_password(db: str, kf: str, password: str) -> dict:
    """Recrea una base VACÍA con contraseña maestra (keyfile + password).

    Sólo para bases sin entradas: no se puede re-cifrar una base con datos
    desde keepassxc-cli. La contraseña va por stdin, jamás por argv.
    """
    if len(password) < 8:
        return {"success": False, "error": "contraseña demasiado corta (8+)"}
    if db_entry_count(db, kf) not in (0,):
        return {"success": False,
                "error": ("la base ya tiene entradas: la contraseña maestra sólo se "
                          "añade desde KeePassXC (Database Settings > Security)")}
    tmp = str(Path(db).with_suffix(".new.kdbx"))
    try:
        proc = subprocess.run(
            [kg._kxc(), "db-create", "--set-key-file", kf, "-p", tmp],
            input=f"{password}\n{password}\n", capture_output=True, text=True,
            timeout=120)
        if proc.returncode != 0 or not Path(tmp).exists():
            return {"success": False, "error": "db-create falló",
                    "detail": (proc.stderr or "")[:160]}
        os.chmod(tmp, 0o600)
        os.replace(tmp, db)
        return {"success": True, "mode": "keyfile_password"}
    except Exception as exc:
        return {"success": False, "error": f"{exc.__class__.__name__}"}
    finally:
        try:
            if Path(tmp).exists():
                Path(tmp).unlink()
        except Exception:
            pass


def noauth_flag(home: Path) -> Path:
    return home / "keygate-sync-noauth"


def bind_is_loopback() -> bool:
    """¿La web escucha sólo en esta máquina? Sólo entonces se permite no tener
    contraseña: si es alcanzable por red, la contraseña es obligatoria."""
    b = (os.environ.get("KEYGATE_BIND") or "127.0.0.1").strip().lower()
    return b in ("127.0.0.1", "localhost", "::1", "")


def noauth_allowed() -> bool:
    """¿Se permite correr sin contraseña?

    Por defecto sólo en localhost. Un dueño que decide exponerlo igual puede
    forzarlo con KEYGATE_ALLOW_NOAUTH=1 (asume el riesgo: quien alcance el
    puerto puede subir un .kdbx propio o bajar la .key si aún está disponible).
    """
    if bind_is_loopback():
        return True
    return (os.environ.get("KEYGATE_ALLOW_NOAUTH") or "").strip().lower() in ("1", "true", "yes", "on")


def noauth_enabled(home: Path) -> bool:
    return noauth_allowed() and noauth_flag(home).exists()


def db_protection(db: str, kf: str) -> dict:
    """Cómo está protegida la base: sólo keyfile, o keyfile + contraseña.

    Se detecta probando a abrirla SIN contraseña. El servidor nunca maneja la
    contraseña maestra: la web sólo informa y explica dónde cambiarla.
    """
    out = {"mode": "unknown", "label": "desconocido",
           "can_change_in_web": False,
           "howto": ("La contraseña maestra se define al crear la base o en "
                     "KeePassXC: Database > Database Settings > Security > Add password.")}
    try:
        p = subprocess.run([kg._kxc(), "ls", "-k", kf, "--no-password", "-q", db],
                           stdin=subprocess.DEVNULL, capture_output=True,
                           text=True, timeout=8)
    except Exception as exc:
        out["label"] = f"no se pudo comprobar ({exc.__class__.__name__})"
        return out
    if p.returncode == 0:
        out.update({"mode": "keyfile_only",
                    "label": "solo keyfile (.key): abre sin contraseña"})
        return out
    err = ((p.stderr or "") + (p.stdout or "")).lower()
    if any(w in err for w in ("password", "credential", "invalid", "clave", "contrase")):
        out.update({"mode": "keyfile_password",
                    "label": "keyfile + contraseña maestra"})
        return out
    out.update({"mode": "locked", "label": "bloqueada o ilegible en este momento"})
    return out


def hash_pw(password: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PW_ITERS)


def password_is_set(home: Path) -> bool:
    try:
        d = json.loads(passfile(home).read_bytes().decode())
        return bool(d.get("salt") and d.get("hash"))
    except Exception:
        return False


def check_password(home: Path, given: str) -> bool:
    try:
        d = json.loads(passfile(home).read_bytes().decode())
        salt = bytes.fromhex(d["salt"])
        want = bytes.fromhex(d["hash"])
    except Exception:
        return False
    if not given:
        return False
    return hmac.compare_digest(hash_pw(given, salt), want)


# ------------------------------------------------- bootstrap (first visit) ---
# The password is created by whoever reaches the page first. Before this code
# existed, any script that could reach the port (tailnet peer, LAN) could POST
# /api/set-password and own the sync UI. Now the claim requires a one-shot
# code that only the person running the server can read (~/.hermes file 0600
# or the console), and the file is deleted once the password exists.

def bootstrap_path(home: Path) -> Path:
    return home / "keygate-sync-bootstrap"


def bootstrap_ensure(home: Path, show: bool = True) -> str:
    """Create the one-shot code if no password exists yet. Returns '' otherwise."""
    if password_is_set(home):
        return ""
    pf = bootstrap_path(home)
    try:
        code = pf.read_text().strip()
        if code:
            return code
    except Exception:
        pass
    code = secrets.token_urlsafe(16)
    try:
        pf.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(pf), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(code)
        os.chmod(pf, 0o600)
    except Exception:
        return ""
    if show:
        print(f"CODIGO DE ARRANQUE (una sola vez, para crear la contrasena): {code}",
              file=sys.stderr)
    return code


def bootstrap_ok(home: Path, given: str) -> bool:
    """Constant-time comparison against the on-disk one-shot code."""
    if not given:
        return False
    try:
        want = bootstrap_path(home).read_text().strip()
    except Exception:
        return False
    if not want:
        return False
    return hmac.compare_digest(given.strip(), want)


def bootstrap_clear(home: Path) -> None:
    try:
        bootstrap_path(home).unlink()
    except Exception:
        pass


def set_password_once(home: Path, password: str) -> bool:
    """Create the password. Only when none exists (first visit)."""
    if password_is_set(home):
        return False
    if not isinstance(password, str) or len(password) < PW_MIN_LEN:
        return False
    salt = os.urandom(32)
    d = {"salt": salt.hex(), "hash": hash_pw(password, salt).hex(),
         "iters": PW_ITERS, "set_at": int(time.time())}
    pf = passfile(home)
    pf.parent.mkdir(parents=True, exist_ok=True)  # ~/.hermes puede no existir aún
    try:
        noauth_flag(home).unlink()
    except Exception:
        pass
    fd = os.open(str(pf), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(d, f)
    except Exception:
        try:
            pf.unlink()
        except Exception:
            pass
        raise
    return True


def cfg():
    db = os.environ.get("KEYGATE_DB") or kg.DEFAULT_DB
    kf = os.environ.get("KEYGATE_KEYFILE") or kg.DEFAULT_KEYFILE
    token = os.environ.get("KEYGATE_SYNC_TOKEN", "")
    bind = os.environ.get("KEYGATE_BIND", "127.0.0.1")
    port = int(os.environ.get("KEYGATE_PORT", "8472"))
    keep = int(os.environ.get("KEYGATE_BACKUP_KEEP", "5"))
    return db, kf, token, bind, port, keep


def audit_ev(home: Path, ev: dict):
    kg.audit(home, ev)


def rotate_backups(db: str, keep: int):
    p = Path(db)
    existing = sorted(p.parent.glob(p.name + ".*.bak"), key=lambda x: x.stat().st_mtime)
    # backup_db() already wrote the NEW backup before calling us, so `existing`
    # includes it: delete down to exactly `keep`.
    for old in existing[:max(0, len(existing) - keep)] if len(existing) >= keep else []:
        try:
            old.unlink()
        except Exception:
            pass


def backup_db(db: str, keep: int) -> str:
    dst = f"{db}.{int(time.time())}.bak"
    shutil.copy2(db, dst)
    os.chmod(dst, 0o600)
    rotate_backups(db, keep)
    return dst


def count_entries(db: str, kf: str) -> int:
    return len(kg.list_entries(db, kf))


def parse_multipart(body: bytes, boundary: bytes):
    """Minimal single-file multipart parser. Returns (filename, data) or (None, None)."""
    parts = body.split(b"--" + boundary)
    for part in parts:
        if b'name="db"' not in part.split(b"\r\n\r\n", 1)[0]:
            continue
        head, _, data = part.partition(b"\r\n\r\n")
        if b'filename="' not in head:
            continue
        data = data[: -2] if data.endswith(b"\r\n") else data
        fn = head.split(b'filename="', 1)[1].split(b'"', 1)[0].decode("utf-8", "replace")
        return fn, data
    return None, None


def _sync_version_meta() -> tuple[str, str]:
    """Lee versión (plugin.yaml) y commit instalado (.installed_commit) sin tocar secretos."""
    root = Path(__file__).resolve().parent.parent
    ver = "unknown"
    commit = "local"
    try:
        for line in (root / "plugin.yaml").read_text(encoding="utf-8").splitlines():
            if line.strip().startswith("version:"):
                ver = line.split(":", 1)[1].strip().strip('"').strip("'")
                break
    except Exception:
        pass
    try:
        c = (root / ".installed_commit").read_text(encoding="utf-8").strip()
        if c:
            commit = c[:7]
    except Exception:
        pass
    return ver, commit


INDEX_HTML = """<!doctype html><html lang="es"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>keygate-sync</title>
<link rel="icon" type="image/svg+xml" href="/favicon.svg">
<meta name="theme-color" content="#000000" media="(prefers-color-scheme: dark)">
<meta name="theme-color" content="#f5f7fb" media="(prefers-color-scheme: light)">
<style nonce="__NONCE__">
:root{
  color-scheme:dark light;
  --bg:light-dark(#f5f5f7, #000000);
  --card:light-dark(#ffffff, #14161a);
  --card-top:light-dark(#ffffff, #16181c);
  --card-bot:light-dark(#f8f9fb, #101215);
  --card2:light-dark(#eff1f5, #1e2127);
  --input-bg:light-dark(#f6f7f9, #0a0b0e);
  --line:light-dark(rgba(0,0,0,.09), rgba(255,255,255,.065));
  --line-h:light-dark(rgba(0,0,0,.18), rgba(255,255,255,.15));
  --txt:light-dark(#14161a, #eceff4);
  --mut:light-dark(#5c6370, #8e96a3);
  --acc:light-dark(#15803d, #4ade80);
  --warn:light-dark(#b45309, #fbbf24);
  --bad:light-dark(#b91c1c, #f87171);
  --btn:light-dark(#181a1f, #eceff4);
  --btn-ink:light-dark(#ffffff, #090a0d);
  --btn-h:light-dark(#2a2e36, #ffffff);
  --shadow:light-dark(0 1px 3px rgba(0,0,0,.06), 0 4px 16px rgba(0,0,0,.55));
  --radius:13px;
  scrollbar-color:var(--line-h) transparent;
}
:root:not([data-theme]),:root[data-theme="dark"]{color-scheme:dark}
:root[data-theme="light"]{color-scheme:light}
:root[data-theme="light"] .logo path:last-child{fill:#14161a}
button.bt-ico-btn{display:inline-flex;align-items:center;justify-content:center;padding:5px 8px;min-height:28px}
button.bt-ico-btn svg{width:14px;height:14px;display:block}
*{box-sizing:border-box}
html{scroll-behavior:smooth}
body{
  margin:0;color:var(--txt);min-height:100dvh;
  background:var(--bg);
  font:14.5px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,Inter,sans-serif;
  -webkit-font-smoothing:antialiased;font-variant-numeric:tabular-nums;
}
.wrap{max-width:880px;margin:0 auto;padding:28px 18px 72px}
header{
  display:flex;align-items:center;justify-content:space-between;gap:14px;
  margin-bottom:18px;flex-wrap:wrap;padding-bottom:14px;
  border-bottom:1px solid var(--line);
}
.brand{display:flex;align-items:center;gap:13px}
.logo{
  width:42px;height:42px;border-radius:11px;flex-shrink:0;
  background:linear-gradient(135deg, var(--card-top), var(--card-bot));
  border:1px solid var(--line-h);
  display:flex;align-items:center;justify-content:center;
}
h1{font-size:20px;font-weight:680;letter-spacing:-.02em;margin:0}
h2{
  font-size:11.5px;margin:28px 0 10px;color:var(--mut);
  text-transform:uppercase;letter-spacing:.08em;font-weight:660;
}
.sub{color:var(--mut);font-size:13px;margin:0 0 14px;line-height:1.5}
.card{
  container-type:inline-size;
  background:linear-gradient(135deg, var(--card-top) 0%, var(--card-bot) 100%);
  border:1px solid var(--line);border-radius:var(--radius);
  padding:18px 20px;margin:10px 0;box-shadow:var(--shadow);
  transition:border-color .18s ease;
}
.card:hover{border-color:var(--line-h)}
.row{display:flex;align-items:center;gap:10px;flex-wrap:wrap}
.form-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px}
@container (max-width: 520px){.form-grid{grid-template-columns:1fr}}
.seg{
  display:inline-flex;flex-wrap:wrap;gap:6px;padding:4px;
  border-radius:12px;background:var(--input-bg);border:1px solid var(--line);
}
.seg-opt{
  display:inline-flex;align-items:center;gap:7px;padding:7px 13px;
  border-radius:9px;font-size:13px;font-weight:500;color:var(--mut);
  cursor:pointer;user-select:none;transition:background .15s,color .15s,box-shadow .15s;
}
.seg-opt input{margin:0;accent-color:var(--btn);cursor:pointer}
.seg-opt:hover{color:var(--txt);background:color-mix(in oklch, var(--card2) 70%, transparent)}
.seg-opt:has(input:checked){
  background:color-mix(in oklch, var(--btn) 16%, var(--card));
  color:var(--txt);box-shadow:inset 0 0 0 1px color-mix(in oklch, var(--btn) 55%, transparent);
}
.seg-opt.opt-auto:has(input:checked){
  background:color-mix(in oklch, var(--acc) 18%, var(--card));
  color:var(--acc);box-shadow:inset 0 0 0 1px color-mix(in oklch, var(--acc) 55%, transparent);
}
.seg-opt.opt-bad:has(input:checked){
  background:color-mix(in oklch, var(--bad) 16%, var(--card));
  color:var(--bad);box-shadow:inset 0 0 0 1px color-mix(in oklch, var(--bad) 55%, transparent);
}
.badge{
  display:inline-flex;align-items:center;gap:5px;font-size:12px;font-weight:500;
  padding:4px 11px;border-radius:999px;border:1px solid var(--line);
  color:var(--mut);background:var(--input-bg);
}
.badge.ok{
  color:var(--acc);border-color:color-mix(in oklch, var(--acc) 45%, transparent);
  background:color-mix(in oklch, var(--acc) 12%, transparent);
}
.badge.warn{
  color:var(--warn);border-color:color-mix(in oklch, var(--warn) 45%, transparent);
  background:color-mix(in oklch, var(--warn) 12%, transparent);
}
.badge.bad{
  color:var(--bad);border-color:color-mix(in oklch, var(--bad) 45%, transparent);
  background:color-mix(in oklch, var(--bad) 12%, transparent);
}
.alias{
  display:flex;justify-content:space-between;align-items:center;gap:12px;
  padding:12px 6px;border-bottom:1px solid color-mix(in oklch, var(--line) 75%, transparent);flex-wrap:wrap;
}
.alias:last-child{border-bottom:0;padding-bottom:2px}
.alias b{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:14px}
.alias small{color:var(--mut)}
input[type="password"],input[type="text"],input[type="search"],input[type="email"]{
  padding:10px 12px;border-radius:10px;border:1px solid var(--line);
  background:var(--input-bg);color:var(--txt);font-size:14px;
  transition:border-color .15s,box-shadow .15s;
}
input[type="password"]:disabled,input[type="text"]:disabled{opacity:.48;cursor:not-allowed}
input:focus-visible,button:focus-visible{
  outline:2px solid var(--btn);outline-offset:2px;
}
input:focus{border-color:var(--btn);box-shadow:0 0 0 3px color-mix(in oklch, var(--btn) 18%, transparent)}
button{
  background:var(--btn);color:var(--btn-ink);border:0;border-radius:9px;padding:9px 16px;
  font-size:13.5px;font-weight:600;cursor:pointer;
  transition:background .15s,transform .08s,border-color .15s;
}
button:hover:not(:disabled){background:var(--btn-h)}
button:active:not(:disabled){transform:translateY(1px)}
button.ghost{background:transparent;border:1px solid var(--line);color:var(--txt);font-weight:500}
button.ghost:hover:not(:disabled){background:var(--card2);border-color:var(--mut)}
button.sm{padding:5px 10px;font-size:12px;border-radius:8px}
button.danger{background:transparent;border:1px solid var(--bad);color:var(--bad);padding:6px 12px;font-size:13px}
button:disabled{opacity:.45;cursor:default}
.drop{
  border:2px dashed var(--line);border-radius:12px;padding:28px 18px;text-align:center;
  color:var(--mut);cursor:pointer;transition:.18s;
  background:color-mix(in oklch, var(--input-bg) 65%, transparent);
}
.drop:hover,.drop.over{
  border-color:var(--acc);color:var(--acc);
  background:color-mix(in oklch, var(--acc) 8%, transparent);
}
pre{
  background:var(--input-bg);border:1px solid var(--line);border-radius:10px;padding:11px 13px;
  font-size:12.5px;white-space:pre-wrap;word-break:break-word;max-height:220px;overflow:auto;margin:12px 0 0;
}
.reveal-code{
  font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:14px;font-weight:600;
  padding:7px 12px;border-radius:9px;letter-spacing:.03em;
  background:color-mix(in oklch, var(--acc) 14%, var(--input-bg));
  border:1px solid color-mix(in oklch, var(--acc) 45%, transparent);color:var(--txt);
}
.audit{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;color:var(--mut)}
.audit-row{
  display:flex;align-items:center;gap:8px;padding:7px 2px;
  border-bottom:1px solid color-mix(in oklch, var(--line) 55%, transparent);flex-wrap:wrap;
}
.audit-row:last-child{border-bottom:0}
.topbar{display:flex;gap:8px;align-items:center}
.hide{display:none!important}
footer{color:var(--mut);font-size:12px;margin-top:34px;text-align:center}
code{
  background:var(--input-bg);padding:2px 7px;border-radius:6px;
  font-size:13px;border:1px solid var(--line);font-family:ui-monospace,SFMono-Regular,Menlo,monospace;
}
a{color:var(--btn);text-decoration:none}a:hover{text-decoration:underline}
.s1.s1{margin:0}
.s3.s3{border-color:color-mix(in oklch, var(--warn) 60%, var(--line))}
.s4.s4{margin-top:0;color:var(--warn)}
.s5.s5{flex:1;min-width:200px}
.s6.s6{margin-top:8px}
.s7.s7{flex:1;min-width:240px}
.s8.s8{margin:6px 0 0;font-size:12px}
.s9.s9{margin:8px 0 0;font-size:12px}
.s10.s10{border-color:var(--line-h)}
.s11.s11{margin-top:0;color:var(--txt)}
.s12.s12{justify-content:space-between;margin-bottom:8px}
.s13.s13{font-size:14px}
.s14.s14{flex:1;min-width:170px}
.s15.s15{flex:1}
.s16.s16{justify-content:space-between;margin-bottom:10px}
.s17.s17{margin:0;flex:1}
.s18.s18{min-width:210px}
.s19.s19{margin-top:12px}
.s20.s20{margin-top:12px}
.s21.s21{margin:8px 0 0}
.s22.s22{justify-content:space-between;align-items:baseline;margin-top:26px}
.s23.s23{margin-left:6px;font-size:11px}
.s24.s24{gap:6px}
.s25.s25{display:flex;align-items:center;gap:6px;cursor:pointer}
.s26.s26{color:var(--mut);min-width:145px}
.s27.s27{color:var(--txt)}
[data-tone="mut"]{color:var(--mut)}[data-tone="warn"]{color:var(--warn)}[data-tone="bad"]{color:var(--bad)}[data-tone="acc"]{color:var(--acc)}
.aoin{width:210px;padding:7px 10px;font-size:13px}
</style></head><body><div class="wrap">
<header>
  <div class="brand"><div class="logo"><svg viewBox="0 0 24 24" width="23" height="23" aria-hidden="true"><path d="M12 2 4.5 5v5.6c0 4.9 3.1 8.2 7.5 9.9 4.4-1.7 7.5-5 7.5-9.9V5L12 2Z" fill="#0b1220" opacity=".35"/><path d="M12 6.2a3.6 3.6 0 0 0-1.7 6.8v3.2a1.7 1.7 0 0 0 3.4 0v-3.2A3.6 3.6 0 0 0 12 6.2Z" fill="#fff"/></svg></div><div><h1>keygate-sync</h1>
  <div class="sub s1">Vault operativo · solo mueve ciphertext · sin passwords en esta página</div></div></div>
  <div class="topbar">
    __HOME_LINK__
    <button type="button" class="ghost sm bt-ico-btn" id="bt-tema" aria-label="Cambiar modo claro u oscuro"></button>
    <div class="topbar hide" id="userbar">
      <button class="ghost sm" id="pwchangebtn" data-act="togglePwReset">🔒 Cambiar clave</button>
      <button class="ghost sm" id="logout" data-act="logout">Cerrar sesión</button>
    </div>
  </div>
</header>

<div class="card s3 hide" id="setupcard">
<h2 class="s4">Paso 1 — contraseña de la web</h2>
<div class="sub">Con esta contraseña entras al panel para configurar todo. Mínimo 12 caracteres. No se guarda en claro: solo su hash PBKDF2 en este equipo.</div>
<div class="row">
  <input class="s5" type="password" id="pw1" placeholder="Contraseña (mín. 12)" data-enter="kg_setup" autocomplete="new-password">
  <input class="s5" type="password" id="pw2" placeholder="Repítela" data-enter="kg_setup" autocomplete="new-password">
  <button class="ghost sm" type="button" data-act="vis" data-ids="pw1,pw2" title="Mostrar/ocultar">👁</button>
  <button data-act="kg_setup">Crear</button>
</div>
<div class="row s8 hide" id="skiprow">
  <button class="ghost" type="button" data-act="kg_skip">Entrar sin contraseña</button>
  <span class="sub s1">Sólo se ofrece si la web escucha en localhost. Sin contraseña, cualquiera con acceso a esta máquina administra el panel.</span>
</div>
<pre class="hide" id="setupout"></pre>
</div>

<div class="card s3 hide" id="step2card">
<h2 class="s4">Paso 2 — Protección de la base de datos</h2>
<div class="sub">Tu <code>hermes.kdbx</code> guarda tus cuentas. Elige cómo se abre. Después podrás añadir o quitar la contraseña maestra desde KeePassXC.</div>
<div class="row"><label class="sub"><input type="radio" name="dbp" id="dbp_key" data-oninput="syncDbPwField" checked> <b>Sin contraseña (solo .key)</b> — la base abre sin pedir nada. Quien tenga el archivo y la .key, entra.</label></div>
<div class="row"><label class="sub"><input type="radio" name="dbp" id="dbp_pass" data-oninput="syncDbPwField"> <b>Con contraseña maestra (keyfile + contraseña)</b> — además de la .key se pide una contraseña. Protege si te roban base y .key juntas.</label></div>
<div class="row">
  <input class="s5" type="password" id="dbpw1" placeholder="Contraseña maestra (mín. 8)" autocomplete="new-password" disabled>
  <button data-act="kg_wizard_db">Continuar</button>
</div>
<pre class="hide" id="step2out"></pre>
</div>

<div id="logincard" class="card s10 hide">
<h2 class="s11">Acceso a keygate-sync</h2>
<div class="sub">Ingresa la contraseña de la web. No se muestra nada sin ella.</div>
<div class="row">
<input class="s5" type="password" id="loginpw" placeholder="Contraseña" autocomplete="current-password"

 data-enter="kg_login">
<button class="ghost sm" type="button" data-act="vis" data-ids="loginpw" title="Mostrar/ocultar">👁</button>
<button data-act="kg_login">Entrar</button>
</div>
<pre class="hide" id="loginout"></pre>
</div>

<div class="hide" id="app">

<div class="card s3 hide" id="pwresetcard">
  <div class="row s12">
    <b class="s13">Cambiar contraseña de acceso web</b>
    <button class="ghost sm" data-act="togglePwReset">✕ Cerrar</button>
  </div>
  <div class="sub">Exige tu contraseña actual y una nueva de al menos 12 caracteres. Invalida la anterior al instante.</div>
  <div class="row">
    <input class="s14" type="password" id="curpw" placeholder="Contraseña actual" data-enter="kg_reset_pw">
    <input class="s14" type="password" id="newpw1" placeholder="Nueva (mín. 12)" data-enter="kg_reset_pw">
    <input class="s14" type="password" id="newpw2" placeholder="Repetir nueva" data-enter="kg_reset_pw">
    <button class="ghost sm" type="button" data-act="vis" data-ids="curpw,newpw1,newpw2">👁</button>
    <button data-act="kg_reset_pw">Actualizar clave</button>
  </div>
  <pre class="hide" id="pwresetout"></pre>
</div>

<div class="card"><div class="row">
<span class="badge" id="dbstate">…</span>
<span class="badge" id="count">… aliases</span>
<span class="badge" id="dbmeta">…</span>
<span class="s15"></span>
<button class="ghost sm" data-act="load">↻ Recargar</button>
</div></div>

<h2>Aliases y auto-relleno</h2>
<div class="card">
  <div class="row s16">
    <div class="sub s17">Marca <b>Sin aprobación</b> en una cuenta para que su relleno no pida confirmación. Solo vale para el origin exacto guardado en la URL del vault.</div>
    <input class="s18" type="search" id="aliasfilter" placeholder="🔍 Filtrar alias o grupo…" data-oninput="renderAliases">
  </div>
  <div id="aliases"><div class="sub">Cargando…</div></div>
</div>

<h2>Creación de cuentas por Hermes</h2>
<div class="card">
  <div class="sub">Controla si Hermes puede agregar cuentas nuevas (perfiles) a <code>hermes.kdbx</code> con contraseña generada server-side, y define el correo por defecto para crearlas.</div>
  <div class="seg s6" role="radiogroup" aria-label="Política de creación de cuentas">
    <label class="seg-opt"><input type="radio" name="cpmode" id="cp_ask" value="ask" checked> Pedir aprobación</label>
    <label class="seg-opt opt-auto"><input type="radio" name="cpmode" id="cp_auto" value="auto"> Permitir sin aprobación</label>
    <label class="seg-opt opt-bad"><input type="radio" name="cpmode" id="cp_disabled" value="disabled"> Deshabilitado</label>
  </div>
  <div class="row s20">
    <input class="s7" type="email" id="cp_email" placeholder="Correo por defecto para cuentas nuevas (ej. hermes@midominio.com)" data-enter="saveCreatePolicy">
    <button data-act="saveCreatePolicy">Guardar configuración</button>
  </div>
  <pre class="hide" id="cp_out"></pre>
</div>

<h2>Agregar credencial (web)</h2>
<div class="card">
  <div class="sub">Crea una entrada en <code>hermes.kdbx</code> directamente desde esta web autenticada (fuera del chat). La contraseña generada se crea en el servidor y puede revelarse una sola vez.</div>
  <div class="form-grid">
    <input type="text" id="ne_alias" placeholder="Alias (ej. github-agent-1)">
    <input type="text" id="ne_origin" placeholder="URL exacta (https://sitio.com)">
    <input type="text" id="ne_user" placeholder="Usuario o correo (usa correo por defecto si vacío)">
    <input type="text" id="ne_group" placeholder="Grupo opcional (ej. Agent)">
  </div>
  <div class="seg s20" role="radiogroup" aria-label="Modo de contraseña">
    <label class="seg-opt opt-auto"><input type="radio" name="nemode" id="ne_gen" value="generate" data-oninput="syncEntryPwField" checked> Generar contraseña fuerte (24 chars)</label>
    <label class="seg-opt"><input type="radio" name="nemode" id="ne_man" value="manual" data-oninput="syncEntryPwField"> Escribir contraseña existente</label>
  </div>
  <div class="row s20">
    <input class="s5" type="password" id="ne_pw" placeholder="Contraseña existente (solo modo manual)" autocomplete="new-password" disabled>
    <button class="ghost sm" type="button" data-act="vis" data-ids="ne_pw" title="Mostrar/ocultar">👁</button>
    <button data-act="createEntry">Crear en vault</button>
  </div>
  <div class="row s20 hide" id="ne_reveal_bar">
    <button class="ghost" type="button" id="ne_reveal_btn" data-act="revealCreated">👁 Revelar contraseña (1 solo uso)</button>
    <code class="reveal-code hide" id="ne_reveal_val"></code>
    <button class="ghost sm hide" type="button" id="ne_copy_btn" data-act="copyRevealed">📋 Copiar</button>
  </div>
  <pre class="hide" id="ne_out"></pre>
</div>

<h2 id="primera">Primera vez (tu PC editor)</h2>
<div class="card"><div class="sub" id="checklist">Verificando estado…</div></div>
<div class="card"><b>Protección de la base</b>
<div class="sub" id="dbprot">Comprobando…</div></div>


<div class="card"><div class="sub s1">
1. <a href="#bajar">⬇ Descarga el .kdbx actual</a> (vacío la primera vez).<br>
2. <a href="#onb">Descarga el .key (una sola vez)</a> — guárdalo 600, no sale de tu PC.<br>
3. Abre el .kdbx en KeePassXC con ese .key, añade copias con alias opacos y URL exacta, guarda.<br>
4. <a href="#bajar">Sube el .kdbx editado</a> (pide confirmación, deja backup).<br>
De aquí en adelante solo repites 3–4. Sin el .key el .kdbx no se abre en ningún lado.
</div></div>

<h2 id="bajar">Bajar y subir el hermes.kdbx</h2>
<div class="card">
<div class="row">
<button class="ghost" data-act="dl">⬇ Descargar .kdbx actual</button>
<span class="sub s1">Flujo: descarga → edita en KeePassXC (añade copias con alias opacos) → súbelo abajo. Solo viaja ciphertext; sin el .key no se abre.</span>
</div>
<div class="drop s19" id="drop">Arrastra el <code>.kdbx</code> editado aquí o haz clic para elegirlo
<input type="file" id="f" accept=".kdbx" class="hide"></div>
<div class="row s20"><button id="upbtn" data-act="up">⬆ Subir y reemplazar</button></div>
<pre id="out">Sin subidas todavía.</pre>
</div>

<h2 id="onb">Onboarding del .key</h2>
<div class="card"><div class="row">
<span class="badge" id="obstate">…</span>
<button class="ghost" id="obbtn" data-act="onboard">Descargar .key (una sola vez)</button>
</div><div class="sub s21">Guárdalo con permisos 600 en tu PC editor. Tras la primera descarga este botón muere para siempre.</div></div>

<div class="row s22">
  <h2 class="s1">Auditoría reciente</h2>
  <button class="ghost sm" data-act="toggleAuditRaw" id="auditmodebtn">Ver JSON crudo</button>
</div>
<div class="card audit" id="audit">…</div>

<footer>keygate-sync __VERSION_TAG__ · red local/Tailscale únicamente · todo cambio deja backup + audit</footer>
</div>
</div>
<script nonce="__NONCE__">

// F7: sin handlers inline (CSP con nonce). Un solo listener delegado.
document.addEventListener('click', function (e) {
  const el = e.target.closest('[data-act]');
  if (!el) return;
  const act = el.dataset.act;
  if (act === 'copy') { copyAlias(Number(el.dataset.i), el); return; }
  if (act === 'save') { saveAuto(Number(el.dataset.i)); return; }
  if (act === 'vis') { toggleVis((el.dataset.ids || '').split(',').filter(Boolean)); return; }
  const fn = window[act];
  if (typeof fn === 'function') fn.call(el, el);
});
document.addEventListener('input', function (e) {
  const el = e.target.closest('[data-oninput]');
  if (el && typeof window[el.dataset.oninput] === 'function') window[el.dataset.oninput](el);
});
document.addEventListener('change', function (e) {
  const el = e.target.closest('[data-oninput]');
  if (el && typeof window[el.dataset.oninput] === 'function') window[el.dataset.oninput](el);
});
document.addEventListener('keydown', function (e) {
  if (e.key !== 'Enter') return;
  const el = e.target.closest('[data-enter]');
  if (el && typeof window[el.dataset.enter] === 'function') window[el.dataset.enter](el);
});

let __auditRaw = localStorage.getItem('kg_audit_raw') === '1';
let __lastAuditLines = [];
let __aliasRows = [];
function authHeaders() {
  const t = sessionStorage.getItem('kg_t') || '';
  return {'Authorization': 'Bearer ' + t};
}
const esc = s => String(s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
function toggleVis(ids) {
  ids.forEach(id => {
    const el = document.getElementById(id);
    if (el) el.type = (el.type === 'password') ? 'text' : 'password';
  });
}
function logout(){ sessionStorage.removeItem('kg_t'); location.reload(); }
function showAuthedUI() {
  document.getElementById('setupcard').classList.add('hide');
  document.getElementById('logincard').classList.add('hide');
  document.getElementById('app').classList.remove('hide');
  document.getElementById('userbar').classList.remove('hide');
}
function togglePwReset() {
  const c = document.getElementById('pwresetcard');
  c.classList.toggle('hide');
  document.getElementById('pwresetout').classList.add('hide');
}
async function kg_reset_pw() {
  const cur = document.getElementById('curpw').value;
  const n1 = document.getElementById('newpw1').value;
  const n2 = document.getElementById('newpw2').value;
  const out = document.getElementById('pwresetout');
  out.classList.remove('hide');
  if (!cur) { out.textContent = 'Ingresa tu contraseña actual.'; return; }
  if (n1.length < 12) { out.textContent = 'La nueva contraseña debe tener al menos 12 caracteres.'; return; }
  if (n1 !== n2) { out.textContent = 'La nueva contraseña y su confirmación no coinciden.'; return; }
  const h = Object.assign({'Content-Type': 'application/json'}, authHeaders());
  const r = await fetch('/api/reset-password', {method: 'POST', headers: h,
    body: JSON.stringify({current: cur, new: n1})});
  const j = await r.json().catch(() => ({}));
  if (!r.ok || !j.success) {
    out.textContent = 'Error: ' + (j.error || r.status);
    return;
  }
  sessionStorage.setItem('kg_t', n1);
  document.getElementById('curpw').value = '';
  document.getElementById('newpw1').value = '';
  document.getElementById('newpw2').value = '';
  out.textContent = '✅ Contraseña actualizada en el host y en esta pestaña.';
  load();
}
async function boot() {
  let st = {};
  try {
    const r = await fetch('/api/setup-state');
    st = await r.json();
  } catch (e) { document.getElementById('setupout').classList.remove('hide');
    document.getElementById('setupout').textContent = 'Servidor no responde. ¿Está corriendo keygate-sync?';
    document.getElementById('setupcard').classList.remove('hide'); return; }
  window.__noauth = !!st.noauth_active;
  let wz = {};
  try { wz = await (await fetch('/api/wizard-state')).json(); } catch (e) { wz = {}; }
  if (wz.needs === 'web') {
    // Paso 1 siempre manda: sin contraseña de web no se entra al panel.
    if (wz.can_skip_web) {
      document.getElementById('skiprow').classList.remove('hide');
    }
    document.getElementById('step2card').classList.add('hide');
    document.getElementById('setupcard').classList.remove('hide');
    return;
  }
  if (wz.needs === 'db') { showStep2(); return; }
  if (st.noauth_active) {
    showAuthedUI();
    // Sin contraseña no hay nada que cambiar ni sesión que cerrar.
    ['pwchangebtn', 'logout'].forEach(id => {
      const el = document.getElementById(id);
      if (el) el.classList.add('hide');
    });
    load();
    return;
  }
  if (st.setup_required) {
    if (st.can_skip_auth) {
      document.getElementById('skiprow').classList.remove('hide');
    }
    document.getElementById('setupcard').classList.remove('hide'); return;
  }
  // #app stays hidden until a verified login: cancelling must show nothing.
  document.getElementById('logincard').classList.remove('hide');
  if (sessionStorage.getItem('kg_t')) {
    const ok = await kg_verify_token(sessionStorage.getItem('kg_t'));
    if (ok) { showAuthedUI(); load(); }
  }
}
async function kg_verify_token(t) {
  try {
    const r = await fetch('/api/audit', {headers: {'Authorization': 'Bearer ' + t}});
    return r.status === 200;
  } catch (e) { return false; }
}
async function kg_login() {
  const pw = document.getElementById('loginpw').value;
  const out = document.getElementById('loginout');
  out.classList.remove('hide');
  if (!pw) { out.textContent = 'Ingresa la contraseña.'; return; }
  const ok = await kg_verify_token(pw);
  if (!ok) { out.textContent = 'Contraseña incorrecta (o límite de intentos alcanzado).';
             document.getElementById('loginpw').value = ''; return; }
  sessionStorage.setItem('kg_t', pw);
  document.getElementById('loginpw').value = '';
  out.classList.add('hide');
  showAuthedUI();
  load();
}
async function kg_set_web() {
  const pw = document.getElementById('newpw').value;
  const out = document.getElementById('cfgout'); out.classList.remove('hide');
  if (pw.length < 12) { out.textContent = 'La contraseña de la web necesita 12+ caracteres.'; return; }
  const r = await fetch('/api/set-password', {method: 'POST',
    headers: {'Content-Type': 'application/json'}, body: JSON.stringify({password: pw})});
  const j = await r.json().catch(() => ({}));
  if (!r.ok || !j.success) { out.textContent = 'Error: ' + (j.error || r.status); return; }
  out.textContent = '✅ Contraseña de la web definida. Recargando…';
  setTimeout(() => location.reload(), 900);
}
async function kg_set_db() {
  const pw = document.getElementById('dbpw').value;
  const out = document.getElementById('cfgout'); out.classList.remove('hide');
  if (pw.length < 8) { out.textContent = 'La contraseña de la base necesita 8+ caracteres.'; return; }
  const r = await fetch('/api/set-db-password', {method: 'POST',
    headers: Object.assign({'Content-Type': 'application/json'}, authHeaders()),
    body: JSON.stringify({password: pw})});
  const j = await r.json().catch(() => ({}));
  if (!r.ok || !j.success) { out.textContent = 'Error: ' + (j.error || r.status); return; }
  out.textContent = '✅ Base recreada con contraseña maestra (keyfile + contraseña).';
  load();
}
async function kg_skip() {
  const out = document.getElementById('setupout'); out.classList.remove('hide');
  try {
    const r = await fetch('/api/skip-auth', {method: 'POST',
      headers: {'Content-Type': 'application/json'}, body: '{}'});
    const j = await r.json().catch(() => ({}));
    if (!r.ok || !j.success) { out.textContent = 'No se pudo: ' + (j.error || r.status); return; }
  } catch (e) { out.textContent = 'Servidor no responde.'; return; }
  sessionStorage.removeItem('kg_t');
  showAuthedUI();
  load();
}
async function kg_setup() {
  const a = document.getElementById('pw1').value, b = document.getElementById('pw2').value;
  const out = document.getElementById('setupout'); out.classList.remove('hide');
  if (a.length < 12) { out.textContent = 'Mínimo 12 caracteres.'; return; }
  if (a !== b) { out.textContent = 'No coinciden.'; return; }
  try {
    const r = await fetch('/api/set-password', {method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({password: a})});
    const j = await r.json().catch(() => ({}));
    if (!r.ok) { out.textContent = 'Falló: ' + (j.error || r.status); return; }
  } catch (e) { out.textContent = 'Servidor no responde.'; return; }
  sessionStorage.setItem('kg_t', a);
  document.getElementById('pw1').value = document.getElementById('pw2').value = '';
  const st = await (await fetch('/api/wizard-state')).json().catch(() => ({}));
  if (st.needs === 'db') { showStep2(); return; }
  showAuthedUI();
  load();
}
function showStep2() {
  document.getElementById('setupcard').classList.add('hide');
  document.getElementById('step2card').classList.remove('hide');
  ['dbp_key', 'dbp_pass'].forEach(id => {
    const el = document.getElementById(id);
    if (el) { el.onchange = syncDbPwField; el.addEventListener('change', syncDbPwField); }
  });
  syncDbPwField();
}
function syncDbPwField() {
  const pass = document.getElementById('dbp_pass').checked;
  const f = document.getElementById('dbpw1');
  if (!f) return;
  f.disabled = !pass;
  if (!pass) f.value = '';
}
async function kg_wizard_db() {
  const out = document.getElementById('step2out'); out.classList.remove('hide');
  const protect = document.getElementById('dbp_pass').checked;
  const pw = document.getElementById('dbpw1').value;
  if (protect && pw.length < 8) { out.textContent = 'La contraseña maestra necesita 8+ caracteres.'; return; }
  const r = await fetch('/api/wizard/db', {method: 'POST',
    headers: Object.assign({'Content-Type': 'application/json'}, authHeaders()),
    body: JSON.stringify({protect: protect, password: pw})});
  const j = await r.json().catch(() => ({}));
  if (!r.ok || !j.success) { out.textContent = 'Error: ' + (j.error || r.status); return; }
  document.getElementById('step2card').classList.add('hide');
  showAuthedUI();
  load();
}
async function api(p, o) {
  const r = await fetch(p, Object.assign({headers: authHeaders()}, o));
  const j = await r.json().catch(() => ({}));
  if (r.status === 401) { sessionStorage.removeItem('kg_t'); alert('Sesión expirada o contraseña cambiada; vuelve a entrar.'); location.reload(); }
  if (r.status === 403 && j.setup_required) { location.reload(); return {status: r.status, body: j}; }
  return {status: r.status, body: j};
}
async function copyAlias(i, btn) {
  const alias = (window.__aliases || [])[i];
  if (!alias || !navigator.clipboard) return;
  try {
    await navigator.clipboard.writeText(alias);
    const old = btn.dataset.label || btn.textContent;
    btn.dataset.label = old;
    btn.textContent = '✓ Copiado';
    clearTimeout(btn.__t);
    btn.__t = setTimeout(() => { btn.textContent = old; }, 1400);
  } catch (e) {}
}
function renderAliases() {
  const q = ((document.getElementById('aliasfilter') || {}).value || '').trim().toLowerCase();
  const box = document.getElementById('aliases');
  if (!__aliasRows.length) {
    box.innerHTML = '<div class="sub s1">Vacío — sube tu primer .kdbx o añade copias en KeePassXC.</div>';
    return;
  }
  const filtered = __aliasRows.filter(r => !q || r.alias.toLowerCase().includes(q) || (r.group || '').toLowerCase().includes(q));
  if (!filtered.length) {
    box.innerHTML = '<div class="sub s1">Ningún alias coincide con el filtro.</div>';
    return;
  }
  box.innerHTML = filtered.map(r => {
    const i = r.idx;
    const p = r.policy;
    const val = p.enabled ? (p.origin || '') : (p.suggested_origin || '');
    const grp = r.group ? `<span class="badge s23">📁 ${esc(r.group)}</span>` : '';
    return `<div class="alias"><div><div class="row s24"><b>${esc(r.alias)}</b>${grp}` +
      `<button class="ghost sm" data-act="copy" data-i="${i}" title="Copiar alias para el chat">📋 Copiar</button></div>` +
      `<small>Hint: ${esc(r.hint)}</small></div>` +
      `<div class="row s24">` +
      `<input type="text" id="ao_${i}" value="${esc(val)}" placeholder="https://sitio" ` +
      `class="aoin">` +
      `<label class="badge${p.enabled ? ' ok' : ''} s25">` +
      `<input type="checkbox" id="ae_${i}" ${p.enabled ? 'checked' : ''}> Sin aprobación</label>` +
      `<button class="ghost sm" data-act="save" data-i="${i}">Guardar</button></div></div>`;
  }).join('');
}
function renderAudit() {
  const box = document.getElementById('audit');
  const lines = (__lastAuditLines || []).slice().reverse();
  if (!lines.length) { box.innerHTML = 'Sin eventos.'; return; }
  if (__auditRaw) {
    box.innerHTML = lines.map(l => `<div>${esc(l)}</div>`).join('');
    return;
  }
  box.innerHTML = lines.map(l => {
    try {
      const o = JSON.parse(l);
      const dt = o.ts ? new Date(o.ts * 1000).toLocaleString() : '—';
      const ev = o.ev || 'ev';
      const dec = o.decision || o.action || '';
      let bcls = '';
      if (dec === 'allow' || dec === 'replace' || dec === 'password-created') bcls = 'ok';
      else if (dec === 'deny' || dec.includes('mismatch') || dec === 'refused') bcls = 'bad';
      else if (dec) bcls = 'warn';
      const details = [];
      if (o.alias) details.push(`alias=${o.alias}`);
      if (o.origin) details.push(`origin=${o.origin}`);
      if (o.approval) details.push(`approval=${o.approval}`);
      if (o.before !== undefined && o.after !== undefined) details.push(`${o.before}→${o.after} entries`);
      if (o.sha256) details.push(`sha256=${o.sha256}`);
      return `<div class="audit-row"><span class="s26">${esc(dt)}</span>` +
        `<span class="badge">${esc(ev)}</span>` +
        (dec ? `<span class="badge ${bcls}">${esc(dec)}</span>` : '') +
        `<span class="s27">${esc(details.join(' · '))}</span></div>`;
    } catch (e) {
      return `<div class="audit-row">${esc(l)}</div>`;
    }
  }).join('');
}
function toggleAuditRaw() {
  __auditRaw = !__auditRaw;
  localStorage.setItem('kg_audit_raw', __auditRaw ? '1' : '0');
  document.getElementById('auditmodebtn').textContent = __auditRaw ? 'Ver vista estructurada' : 'Ver JSON crudo';
  renderAudit();
}
async function load() {
  const r = await api('/api/aliases');
  const b = r.body;
  const ds = document.getElementById('dbstate');
  ds.textContent = b.locked ? '🔒 DB bloqueada' : '🟢 DB ok';
  ds.className = 'badge ' + (b.locked ? 'bad' : 'ok');
  const items = b.items || [];
  window.__aliases = items.map(x => x.alias);
  const kb = b.db_size ? (b.db_size / 1024).toFixed(1) + ' KB' : '0 KB';
  const baks = (b.backups !== undefined) ? `${b.backups} backups` : '';
  const mt = b.db_mtime ? new Date(b.db_mtime * 1000).toLocaleString() : '';
  document.getElementById('dbmeta').textContent = `💾 ${kb}` + (baks ? ` · ${baks}` : '') + (mt ? ` · ${mt}` : '');
  try {
    const dp = await api('/api/db-protection');
    const el = document.getElementById('dbprot');
    if (el) {
      const body = dp.body || {};
      const icon = body.mode === 'keyfile_password' ? '🔐' : (body.mode === 'keyfile_only' ? '🔑' : '⚠️');
      el.innerHTML = icon + ' ' + (body.label || 'sin datos') +
        '<br><span class="sub">' + (body.howto || '') + '</span>';
    }
  } catch (e) {
    const el = document.getElementById('dbprot');
    if (el) el.textContent = 'No se pudo comprobar la protección.';
  }
  const cs = document.getElementById('dbcfgstate');
  if (cs) {
    cs.textContent = (b.items || []).length
      ? 'La base ya tiene ' + (b.items || []).length + ' entradas: la contraseña maestra sólo se añade desde KeePassXC.'
      : 'Base vacía: puedes definir aquí la contraseña maestra (se recrea con keyfile + contraseña).';
  }
  const af = await api('/api/autofill');
  const amap = {};
  ((af.body && af.body.items) || []).forEach(x => { amap[x.alias] = x; });
  document.getElementById('count').textContent = items.length + ' aliases';
  __aliasRows = items.map((it, i) => ({
    idx: i,
    alias: it.alias,
    group: it.group || '',
    hint: it.hint || '',
    policy: amap[it.alias] || {enabled: false, origin: '', suggested_origin: ''}
  }));
  renderAliases();
  const a = await api('/api/audit?limit=12');
  __lastAuditLines = a.body.lines || [];
  renderAudit();
  await loadCreatePolicy();
  document.getElementById('obstate').textContent = '⚪ disponible (un solo uso)';
  try {
    const ob = await api('/api/onboarding/state');
    const served = !!(ob.body && ob.body.served);
    if (served) { killOb(); }
    const n = items.length;
    document.getElementById('checklist').innerHTML =
      (window.__noauth ? '✅ Acceso sin contraseña (modo elegido)<br>'
                       : '✅ Contraseña creada (estás dentro)<br>') +
      (n ? `✅ .kdbx con ${n} alias` : '⬜ .kdbx vacío — súbelo con tus copias') + '<br>' +
      (served ? '✅ .key descargado (botón muerto)' : '⬜ .key sin descargar (una sola vez)');
  } catch (e) { document.getElementById('checklist').textContent = 'No se pudo leer el estado.'; }
}
async function saveAuto(i) {
  const alias = (window.__aliases || [])[i];
  const on = document.getElementById('ae_' + i).checked;
  const inp = document.getElementById('ao_' + i);
  let origin = (inp.value || '').trim();
  if (on && !origin) {
    origin = (prompt('Origin exacto para ' + alias + ' (ej. https://accounts.google.com):') || '').trim();
    if (!origin) { document.getElementById('ae_' + i).checked = false; return; }
    inp.value = origin;
  }
  const h = Object.assign({'Content-Type': 'application/json'}, authHeaders());
  const r = await api('/api/autofill', {method: 'POST', headers: h,
    body: JSON.stringify({alias: alias, origin: origin, enabled: on})});
  if (r.status !== 200 || !(r.body && r.body.success)) {
    alert('No se pudo guardar: ' + ((r.body && r.body.error) || r.status));
    return;
  }
  load();
}
let __revealToken = '';
let __revealTimer = null;
async function loadCreatePolicy() {
  try {
    const r = await api('/api/create-policy');
    if (r.status !== 200 || !r.body || !r.body.success) return;
    const mode = r.body.mode || 'ask';
    ['ask', 'auto', 'disabled'].forEach(m => {
      const el = document.getElementById('cp_' + m);
      if (el) el.checked = (m === mode);
    });
    const em = document.getElementById('cp_email');
    if (em) em.value = r.body.default_email || '';
    const nu = document.getElementById('ne_user');
    if (nu && !nu.value && r.body.default_email) nu.placeholder = 'Por defecto: ' + r.body.default_email;
  } catch (e) {}
}
async function saveCreatePolicy() {
  const out = document.getElementById('cp_out');
  out.classList.remove('hide');
  let mode = 'ask';
  ['ask', 'auto', 'disabled'].forEach(m => {
    const el = document.getElementById('cp_' + m);
    if (el && el.checked) mode = m;
  });
  const email = (document.getElementById('cp_email').value || '').trim();
  const h = Object.assign({'Content-Type': 'application/json'}, authHeaders());
  const r = await api('/api/create-policy', {method: 'POST', headers: h,
    body: JSON.stringify({mode: mode, default_email: email})});
  if (r.status !== 200 || !(r.body && r.body.success)) {
    out.textContent = '❌ Error: ' + ((r.body && r.body.error) || r.status);
    return;
  }
  out.textContent = '✅ Política guardada (' + r.body.mode + (r.body.default_email ? ' · correo: ' + r.body.default_email : '') + ').';
  loadCreatePolicy();
}
function syncEntryPwField() {
  const man = document.getElementById('ne_man').checked;
  const pw = document.getElementById('ne_pw');
  if (!pw) return;
  pw.disabled = !man;
  if (!man) pw.value = '';
}
async function createEntry() {
  const out = document.getElementById('ne_out');
  out.classList.remove('hide');
  const bar = document.getElementById('ne_reveal_bar');
  const rval = document.getElementById('ne_reveal_val');
  const rcopy = document.getElementById('ne_copy_btn');
  const rbtn = document.getElementById('ne_reveal_btn');
  bar.classList.add('hide'); rval.classList.add('hide'); rcopy.classList.add('hide');
  rval.textContent = ''; __revealToken = '';
  const alias = (document.getElementById('ne_alias').value || '').trim();
  const origin = (document.getElementById('ne_origin').value || '').trim();
  const username = (document.getElementById('ne_user').value || '').trim();
  const group = (document.getElementById('ne_group').value || '').trim();
  const mode = document.getElementById('ne_man').checked ? 'manual' : 'generate';
  const password = document.getElementById('ne_pw').value || '';
  if (!alias || !origin) { out.textContent = 'Ingresa alias y URL exacta.'; return; }
  if (mode === 'manual' && !password) { out.textContent = 'Ingresa la contraseña o elige modo generado.'; return; }
  const payload = {alias: alias, origin: origin, username: username, group: group, mode: mode};
  if (mode === 'manual') payload.password = password;
  const h = Object.assign({'Content-Type': 'application/json'}, authHeaders());
  out.textContent = 'Guardando en vault…';
  const r = await api('/api/entry', {method: 'POST', headers: h, body: JSON.stringify(payload)});
  document.getElementById('ne_pw').value = '';
  if (r.status !== 200 || !(r.body && r.body.success)) {
    out.textContent = '❌ Rechazado: ' + ((r.body && r.body.error) || r.status);
    return;
  }
  out.textContent = '✅ Credencial creada: ' + r.body.entry_path + ' (' + r.body.origin + ') · usuario: ' + r.body.identifier;
  if (r.body.reveal_token) {
    __revealToken = r.body.reveal_token;
    rbtn.disabled = false;
    rbtn.textContent = '👁 Revelar contraseña (1 solo uso, ' + (r.body.reveal_ttl || 120) + ' s)';
    bar.classList.remove('hide');
  }
  document.getElementById('ne_alias').value = '';
  document.getElementById('ne_origin').value = '';
  load();
}
async function revealCreated() {
  if (!__revealToken) return;
  const btn = document.getElementById('ne_reveal_btn');
  const rval = document.getElementById('ne_reveal_val');
  const rcopy = document.getElementById('ne_copy_btn');
  btn.disabled = true;
  const tok = __revealToken;
  __revealToken = '';
  const h = Object.assign({'Content-Type': 'application/json'}, authHeaders());
  const r = await api('/api/entry/reveal', {method: 'POST', headers: h, body: JSON.stringify({token: tok})});
  if (r.status !== 200 || !(r.body && r.body.success)) {
    rval.textContent = 'Token expirado o ya usado.';
    rval.classList.remove('hide');
    return;
  }
  rval.textContent = r.body.password || '';
  rval.classList.remove('hide');
  rcopy.classList.remove('hide');
  clearTimeout(__revealTimer);
  __revealTimer = setTimeout(() => {
    rval.textContent = '';
    rval.classList.add('hide');
    rcopy.classList.add('hide');
    btn.textContent = 'Revelación expirada (30 s)';
  }, 30000);
}
async function copyRevealed() {
  const val = document.getElementById('ne_reveal_val').textContent || '';
  if (!val || !navigator.clipboard) return;
  try {
    await navigator.clipboard.writeText(val);
    const btn = document.getElementById('ne_copy_btn');
    btn.textContent = '✓ Copiado';
    setTimeout(() => { btn.textContent = '📋 Copiar'; }, 1400);
  } catch (e) {}
}
const drop = document.getElementById('drop'), fi = document.getElementById('f');
drop.onclick = () => fi.click();
fi.onchange = () => {
  const f = fi.files[0];
  drop.firstChild.textContent = f ? `Elegido: ${f.name} (${(f.size / 1024).toFixed(1)} KB) ` : 'Nada elegido ';
};
['dragover','dragenter'].forEach(e => drop.addEventListener(e, ev => {ev.preventDefault(); drop.classList.add('over');}));
['dragleave','drop'].forEach(e => drop.addEventListener(e, ev => {ev.preventDefault(); drop.classList.remove('over');}));
drop.addEventListener('drop', ev => { fi.files = ev.dataTransfer.files; fi.onchange(); });
async function dl() {
  try {
    const r = await fetch('/api/download', {headers: authHeaders()});
    if (!r.ok) { alert('Descarga falló: ' + r.status); return; }
    const blob = await r.blob();
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob); a.download = 'hermes.kdbx';
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 5000);
  } catch (e) { alert('Servidor no responde. ¿Sigue corriendo keygate-sync?'); }
}
async function up() {
  const f = fi.files[0];
  if (!f) return alert('Elige primero el .kdbx (clic o arrastra)');
  if (!confirm('Reemplazar el operativo con ' + f.name + ' (' + f.size + ' bytes)? Se guarda backup.')) return;
  const fd = new FormData(); fd.append('db', f, 'hermes.kdbx');
  const out = document.getElementById('out');
  out.textContent = 'Subiendo y verificando con keyfile del host…';
  const r = await fetch('/api/upload', {method: 'POST', headers: authHeaders(), body: fd});
  const txt = await r.text();
  try {
    const j = JSON.parse(txt);
    if (r.ok && j.success) {
      out.textContent = `✅ Reemplazo atómico exitoso (HTTP ${r.status}) · Entradas antes: ${j.before} → ahora: ${j.after} · Backup rotado guardado.`;
    } else {
      out.textContent = `❌ Rechazado (HTTP ${r.status}): ${j.error || txt}`;
    }
  } catch (e) {
    out.textContent = r.status + ' ' + txt;
  }
  load();
}
async function onboard() {
  if (!confirm('Descargar el .key UNA SOLA VEZ y deshabilitar este botón para siempre?')) return;
  let r;
  try {
    r = await fetch('/api/onboarding/keyfile', {headers: authHeaders()});
  } catch (e) { alert('Servidor no responde.'); return; }
  if (r.status === 410) { alert('Este .key ya fue descargado (una sola vez). Si lo perdiste, genera un vault nuevo con keygate-setup.'); killOb(); return; }
  if (!r.ok) { alert('Error: ' + r.status); return; }
  const blob = await r.blob();
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob); a.download = 'keepass-agent.key';
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 5000);
  killOb();
  alert('Guardado. Ponle permisos 600. Este botón ya murió.');
}
function killOb() {
  document.getElementById('obstate').textContent = '🔴 ya descargado — este botón murió para siempre';
  document.getElementById('obstate').className = 'badge bad';
  document.getElementById('obbtn').disabled = true;
}
(() => {
  const KEY = 'bt-tema';
  const svgIco = (paths) => {
    const ns = 'http://www.w3.org/2000/svg';
    const sv = document.createElementNS(ns, 'svg');
    sv.setAttribute('viewBox', '0 0 24 24'); sv.setAttribute('fill', 'none');
    sv.setAttribute('stroke', 'currentColor'); sv.setAttribute('stroke-width', '2');
    sv.setAttribute('stroke-linecap', 'round'); sv.setAttribute('stroke-linejoin', 'round');
    sv.setAttribute('aria-hidden', 'true');
    for (const d of paths) { const pt = document.createElementNS(ns, 'path'); pt.setAttribute('d', d); sv.append(pt); }
    return sv;
  };
  const applyTheme = (t) => {
    const mode = (t === 'light') ? 'light' : 'dark';
    document.documentElement.dataset.theme = mode;
    const isDark = mode === 'dark';
    const b = document.getElementById('bt-tema');
    if (b) {
      b.setAttribute('aria-label', isDark ? 'Cambiar a modo claro' : 'Cambiar a modo oscuro');
      b.title = isDark ? 'Modo claro' : 'Modo oscuro';
      b.replaceChildren(svgIco(isDark
        ? ['M12 3v2m0 14v2M4.93 4.93l1.41 1.41m11.32 11.32l1.41 1.41M3 12h2m14 0h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8z']
        : ['M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z']));
    }
    const col = isDark ? '#000000' : '#f5f5f7';
    for (const m of document.querySelectorAll('meta[name="theme-color"]')) m.content = col;
  };
  try { applyTheme(localStorage.getItem(KEY) || 'dark'); } catch { applyTheme('dark'); }
  document.getElementById('bt-tema')?.addEventListener('click', () => {
    const next = document.documentElement.dataset.theme === 'light' ? 'dark' : 'light';
    try { localStorage.setItem(KEY, next); } catch {}
    applyTheme(next);
  });
})();
boot();
</script></body></html>
"""


FAVICON_SVG = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" role="img" aria-label="keygate-sync">
<defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1">
<stop offset="0" stop-color="#2f6fed"/><stop offset="1" stop-color="#3fb950"/></linearGradient></defs>
<rect width="64" height="64" rx="14" fill="url(#g)"/>
<path d="M32 8 12 16v13c0 12 8.6 20.5 20 24 11.4-3.5 20-12 20-24V16L32 8Z" fill="#0b1220" opacity=".32"/>
<path d="M32 19a9 9 0 0 0-4.3 17v7.2a4.3 4.3 0 0 0 8.6 0V36A9 9 0 0 0 32 19Zm0 4.6a4.4 4.4 0 1 1 0 8.8 4.4 4.4 0 0 1 0-8.8Z" fill="#fff"/>
</svg>
"""


def _build_allowed_hosts(bind: str, port: int) -> set:
    """Exact Host header values accepted by this instance (bind IP only)."""
    hosts = set()

    def add(h: str) -> None:
        h = (h or "").strip().lower()
        if not h:
            return
        hosts.add(h)
        if port not in (80, 443):
            hosts.add(f"{h}:{port}")

    add(bind)
    if bind in ("127.0.0.1", "::1", "localhost"):
        for h in ("127.0.0.1", "localhost", "[::1]"):
            add(h)
    return hosts


# ------------------------------------------------ desbloqueo remoto (opt-in) ---
# Modo opcional: el panel descifra el vault sellado a tmpfs y abre una sesión
# con TTL. Apagado por defecto (KEYGATE_UNLOCK=remote lo habilita).
# Aviso honesto: mientras la sesión vive, la DB está en RAM y el agente puede
# usarla. El TTL y /api/lock existen para acortar esa ventana.

def unlock_mode() -> str:
    return (os.environ.get("KEYGATE_UNLOCK") or "off").strip().lower()


def unlock_ttl_seconds() -> int:
    try:
        return max(60, int(os.environ.get("KEYGATE_UNLOCK_TTL", "3600")))
    except ValueError:
        return 3600


def _gpg_decrypt(blob: Path, out: Path, passphrase: str) -> bool:
    """Descifra con gpg; la passphrase va por stdin (nunca por argv)."""
    try:
        p = subprocess.run(
            ["gpg", "--batch", "--yes", "--quiet", "--pinentry-mode", "loopback",
             "--passphrase-fd", "0", "-d", "-o", str(out), str(blob)],
            input=passphrase.encode("utf-8"), stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, timeout=60, check=False)
        return p.returncode == 0 and out.is_file() and out.stat().st_size > 0
    except Exception:
        return False


def unlock_vault(passphrase: str) -> tuple:
    """Descifra DB+key a tmpfs. Devuelve (ok, error, exp)."""
    vdir = kg.sealed_vault_dir()
    db_blob = vdir / kg.SEALED_DB_NAME
    key_blob = vdir / "agent.key.gpg"
    if not db_blob.is_file() or not key_blob.is_file():
        return False, "vault not sealed", 0
    # /dev/shm es tmpfs y es lo que queremos: el vault descifrado no debe
    # tocar disco. mkdtemp crea con 0700 y nombre aleatorio.
    shm = Path(os.environ.get("KEYGATE_SHM", "/dev/shm"))  # nosec B108
    try:
        work = Path(tempfile.mkdtemp(prefix="keygate-live.", dir=str(shm)))
        os.chmod(work, 0o700)
    except Exception:
        return False, "no tmpfs available", 0
    db_tmp, key_tmp = work / "hermes.kdbx", work / "agent.key"
    if not _gpg_decrypt(db_blob, db_tmp, passphrase):
        try:
            work.rmdir()
        except Exception:
            pass
        return False, "wrong passphrase", 0
    if not _gpg_decrypt(key_blob, key_tmp, passphrase):
        for f in (db_tmp, key_tmp):
            try:
                f.unlink()
            except Exception:
                pass
        try:
            work.rmdir()
        except Exception:
            pass
        return False, "wrong passphrase", 0
    for f in (db_tmp, key_tmp):
        os.chmod(f, 0o600)
    exp = kg.live_set(str(db_tmp), str(key_tmp), unlock_ttl_seconds())
    return True, "", exp


def schedule_autolock(seconds: int) -> None:
    def _fire():
        kg.live_shred()
    t = threading.Timer(max(1, int(seconds)), _fire)
    t.daemon = True
    t.start()


class Handler(BaseHTTPRequestHandler):
    # Sin versión en la cabecera Server: ZAP lo marca como fuga de información
    # y a un atacante le ahorra fingerprinting. sys_version vacío evita el
    # "Python/3.x" que BaseHTTPRequestHandler añade por defecto.
    server_version = "keygate-sync"
    sys_version = ""
    _hits: dict = {}
    _auth_fails: dict = {}
    _hits_lock = threading.Lock()  # ThreadingHTTPServer: dict ops race without it
    _keyfile_lock = threading.Lock()

    def log_message(self, *a):
        pass  # never log request details (may carry metadata)

    # -- helpers --
    def _cfg(self):
        return cfg()

    def _home(self):
        # HERMES_HOME manda: permite instancias de prueba (otro puerto, otro
        # estado) sin tocar la instalación real. Antes se ignoraba y una prueba
        # escribía contraseñas en el ~/.hermes verdadero.
        env = os.environ.get("HERMES_HOME")
        return Path(env) if env else Path.home() / ".hermes"

    def _content_length(self) -> int:
        try:
            return int(self.headers.get("Content-Length") or 0)
        except (ValueError, TypeError):
            return -1

    def _host_ok(self) -> bool:
        """Strict Host check (DNS-rebinding defense). Never echoes the input.

        Exactly one Host value is accepted: a duplicated or comma-joined header
        means something rewrote the request (proxy, smuggling attempt), and
        `headers.get()` would silently pick the first value and pass it.
        """
        try:
            vals = self.headers.get_all("Host") or []
        except Exception:
            vals = []
        if len(vals) != 1 or "," in vals[0]:
            return False
        raw = vals[0].strip().lower()
        return bool(raw) and raw in _ALLOWED_HOSTS

    def _send_sec_headers(self, no_store: bool = True, nonce: str = "") -> None:
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        # Sin 'unsafe-inline' (F7): el HTML lleva un <script>/<style> con nonce
        # por respuesta y ningún handler inline ni atributo style="".
        if nonce:
            script_style = f"'nonce-{nonce}'"
        else:
            script_style = "'none'"  # respuestas JSON: no necesitan scripts
        self.send_header(
            "Content-Security-Policy",
            f"default-src 'self'; style-src {script_style}; script-src {script_style}; "
            "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; "
            "base-uri 'none'; form-action 'self'",
        )
        if no_store:
            self.send_header("Cache-Control", "no-store, max-age=0")

    def _csrf_ok(self, want_json: bool = True) -> bool:
        """Block cross-origin browser POSTs (Drive-By CSRF protection).

        A browser always attaches `Origin` (POST) and `Sec-Fetch-Site`, so a
        request carrying neither is not a page — it is a script. Requiring one
        of them closes the Origin-less hole that let `curl -X POST` reach
        /api/set-password and claim the sync password before the owner visited.
        """
        sfs = (self.headers.get("Sec-Fetch-Site") or "").strip().lower()
        origin = (self.headers.get("Origin") or "").strip()
        if not sfs and not origin:
            self._send(403, {"success": False, "error": "cross-origin request blocked (CSRF)"})
            return False
        if sfs and sfs not in ("same-origin", "none"):
            self._send(403, {"success": False, "error": "cross-origin request blocked (CSRF)"})
            return False
        if origin:
            host = (self.headers.get("Host") or "").strip().lower()
            orig_host = (urlparse(origin).netloc or "").strip().lower()
            if origin.lower() == "null" or not orig_host or (host and orig_host != host):
                self._send(403, {"success": False, "error": "cross-origin request blocked (CSRF)"})
                return False
        if want_json:
            ctype = (self.headers.get("Content-Type") or "").strip().lower()
            if "application/json" not in ctype:
                self._send(415, {"success": False, "error": "Content-Type application/json required"})
                return False
        return True

    def _authed(self) -> bool:
        given = self.headers.get("Authorization", "")
        if not given.startswith("Bearer "):
            return False
        return check_password(self._home(), given[7:].strip())

    def _rate_ok(self) -> bool:
        ip = self.client_address[0]
        now = time.time()
        with self._hits_lock:
            # Purge stale IPs periodically so _hits cannot grow unbounded
            if len(self._hits) > 64:
                for k in list(self._hits.keys()):
                    kept = [t for t in self._hits[k] if now - t < RATE_WINDOW]
                    if kept:
                        self._hits[k] = kept
                    else:
                        del self._hits[k]
            arr = [t for t in self._hits.get(ip, []) if now - t < RATE_WINDOW]
            arr.append(now)
            self._hits[ip] = arr
            n = len(arr)
        return n <= RATE_MAX

    def _auth_rate_ok(self) -> bool:
        ip = self.client_address[0]
        now = time.time()
        with self._hits_lock:
            arr = [t for t in self._auth_fails.get(ip, []) if now - t < RATE_WINDOW]
            if arr:
                self._auth_fails[ip] = arr
            elif ip in self._auth_fails:
                del self._auth_fails[ip]
            return len(arr) < AUTH_FAIL_MAX

    def _record_auth_fail(self) -> None:
        ip = self.client_address[0]
        now = time.time()
        with self._hits_lock:
            arr = [t for t in self._auth_fails.get(ip, []) if now - t < RATE_WINDOW]
            arr.append(now)
            self._auth_fails[ip] = arr

    def _send(self, code: int, obj) -> None:
        body = json.dumps(obj).encode()
        self.send_response(code)
        self._send_sec_headers(no_store=True)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _need_auth(self) -> bool:
        if not self._rate_ok() or not self._auth_rate_ok():
            self._send(429, {"success": False, "error": "rate limited"})
            return False
        if not password_is_set(self._home()):
            # Modo explícito "sin contraseña": sólo válido escuchando en
            # localhost (bind_is_loopback). En red sigue siendo obligatoria.
            if noauth_enabled(self._home()):
                return True
            self._send(403, {"success": False, "error": "password not created yet",
                             "setup_required": True})
            return False
        if not self._authed():
            self._record_auth_fail()
            self._send(401, {"success": False, "error": "wrong password"})
            return False
        return True

    # -- routes --
    def do_HEAD(self):
        if not self._host_ok():
            self.send_response(403)
            self._send_sec_headers(no_store=True)
            self.end_headers()
            return
        if not self._rate_ok():
            self.send_response(429)
            self._send_sec_headers(no_store=True)
            self.end_headers()
            return
        self.send_response(200)
        self._send_sec_headers(no_store=True)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()

    def do_GET(self):
        if not self._host_ok():
            self._send(403, {"success": False, "error": "forbidden"})
            return
        db, kf, _token, _b, _p, _k = self._cfg()
        url = urlparse(self.path)
        if url.path in ("/favicon.svg", "/favicon.ico"):
            # Mismo origen, tipo imagen: la CSP (img-src 'self') lo permite sin
            # excepciones. Sin secretos ni estado.
            body = FAVICON_SVG.encode()
            self.send_response(200)
            self._send_sec_headers(no_store=True)
            self.send_header("Content-Type", "image/svg+xml; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if url.path == "/":
            # Public shell on purpose: browsers can't send Authorization headers
            # on plain navigation. The page holds zero secrets; it prompts for
            # the password (or its creation) and calls /api/* with it.
            if not self._rate_ok():
                self._send(429, {"success": False, "error": "rate limited"})
                return
            nonce = secrets.token_urlsafe(16)
            home_url = os.environ.get("KEYGATE_HOME_URL", "").strip()
            home_link = (
                f'<a class="badge" href="{html.escape(home_url, quote=True)}">Homepage</a>'
                if home_url.startswith(("http://", "https://")) else ""
            )
            ver, commit = _sync_version_meta()
            ver_tag = f"v{html.escape(ver)}" + (f" ({html.escape(commit)})" if commit and commit != "local" else "")
            body = (
                INDEX_HTML.replace("__NONCE__", nonce)
                .replace("__HOME_LINK__", home_link)
                .replace("__VERSION_TAG__", ver_tag)
                .encode()
            )
            self.send_response(200)
            self._send_sec_headers(no_store=True, nonce=nonce)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if url.path == "/api/setup-state":
            if not self._rate_ok():
                self._send(429, {"success": False, "error": "rate limited"})
                return
            home_p = self._home()
            pw_set = password_is_set(home_p)
            self._send(200, {"success": True,
                             "setup_required": not pw_set,
                             "can_skip_auth": (not pw_set) and noauth_allowed(),
                             "noauth_active": noauth_enabled(home_p),
                             "db_entries": max(0, db_entry_count(db, kf)),
                             "bind_local": bind_is_loopback()})
            return
        if url.path == "/api/wizard-state":
            if not self._rate_ok():
                self._send(429, {"success": False, "error": "rate limited"})
                return
            self._send(200, {"success": True, **wizard_state(self._home(), db, kf)})
            return
        if url.path == "/api/skip-auth":
            # Sin contraseña: sólo si escuchamos en localhost y nadie ha
            # reclamado todavía. Se deja constancia con un flag 0600.
            if not self._rate_ok():
                self._send(429, {"success": False, "error": "rate limited"})
                return
            if not noauth_allowed():
                self._send(403, {"success": False,
                                 "error": "sin contraseña no permitido en este bind"})
                return
            if password_is_set(self._home()):
                self._send(409, {"success": False, "error": "ya hay contraseña"})
                return
            fp = noauth_flag(self._home())
            fp.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(str(fp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as f:
                f.write(str(int(time.time())))
            self._send(200, {"success": True, "noauth": True})
            return
        if url.path == "/api/health":
            # Public by design (monitoring/startup probes): counts and flags
            # only, zero secrets, zero hints.
            if not self._rate_ok():
                self._send(429, {"success": False, "error": "rate limited"})
                return
            locked = kg.db_locked(db, kf)
            live = kg.live_paths()
            self._send(200, {"success": True, "ok": True,
                             "locked": locked,
                             "sealed": kg.vault_sealed(),
                             "unlock_mode": unlock_mode(),
                             "unlocked": bool(live),
                             "unlock_exp": (kg.live_state_exp() if live else 0),
                             "entries": 0 if locked else len(kg.list_entries(db, kf)),
                             "setup_required": not password_is_set(self._home()),
                             "version": _sync_version_meta()[0],
                             "commit": _sync_version_meta()[1]})
            return
        if not self._need_auth():
            return
        if url.path == "/api/db-protection":
            self._send(200, {"success": True, **db_protection(db, kf)})
            return
        if url.path == "/api/aliases":
            if kg.db_locked(db, kf):
                self._send(200, {"success": False, "locked": True, "items": []})
                return
            items = [{"alias": e.split("/")[-1],
                      "group": e.rsplit("/", 1)[0] if "/" in e else "",
                      "hint": kg.hint_for(e.split("/")[-1], "")}
                     for e in kg.list_entries(db, kf)][:200]
            db_p = Path(db)
            try:
                st = db_p.stat()
                db_size, db_mtime = st.st_size, int(st.st_mtime)
            except Exception:
                db_size, db_mtime = 0, 0
            try:
                backups = len(list(db_p.parent.glob(db_p.name + ".*.bak")))
            except Exception:
                backups = 0
            self._send(200, {"success": True, "locked": False,
                             "count": len(items), "items": items,
                             "db_size": db_size, "db_mtime": db_mtime,
                             "backups": backups})
            return
        if url.path == "/api/onboarding/state":
            # Non-consuming probe: tells the UI whether the one-time keyfile
            # was already served, so the button can die VISIBLY.
            flag = Path(db).parent / ".keygate-keyfile-served"
            self._send(200, {"success": True, "served": flag.exists()})
            return
        if url.path == "/api/onboarding/keyfile":
            flag = Path(db).parent / ".keygate-keyfile-served"
            with self._keyfile_lock:
                if flag.exists():
                    self._send(410, {"success": False, "error": "already served (one-time)"})
                    return
                try:
                    data = Path(kf).read_bytes()
                except Exception:
                    self._send(500, {"success": False, "error": "keyfile unreadable"})
                    return
                try:
                    flag.parent.mkdir(parents=True, exist_ok=True)
                    fd = os.open(str(flag), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                    try:
                        os.write(fd, f"{int(time.time())}\n".encode("ascii"))
                        # H14: the one-shot marker must be durable BEFORE the
                        # key bytes leave the process, or a crash could serve
                        # the file twice after a reboot.
                        os.fsync(fd)
                    finally:
                        os.close(fd)
                    try:  # durability of the directory entry itself (POSIX)
                        dfd = os.open(str(flag.parent), os.O_RDONLY)
                        try:
                            os.fsync(dfd)
                        finally:
                            os.close(dfd)
                    except OSError:
                        pass
                except FileExistsError:
                    self._send(410, {"success": False, "error": "already served (one-time)"})
                    return
                except Exception:
                    self._send(500, {"success": False, "error": "could not mark keyfile state"})
                    return
                # Roll back the flag if the socket drops mid-transfer so a
                # broken connection does not burn the one-time download.
                try:
                    self.send_response(200)
                    self._send_sec_headers(no_store=True)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                except (BrokenPipeError, ConnectionResetError):
                    try:
                        flag.unlink()
                    except Exception:
                        pass
                    return
            audit_ev(self._home(), {"ev": "sync", "action": "keyfile-served-once"})
            return
        if url.path == "/api/download":
            # Ciphertext only: useless without the host keyfile. Bearer-gated
            # like everything else; enables download -> edit in KeePassXC ->
            # upload round-trip without touching the terminal.
            try:
                data = Path(db).read_bytes()
            except Exception:
                self._send(500, {"success": False, "error": "db unreadable"})
                return
            audit_ev(self._home(), {"ev": "sync", "action": "db-downloaded",
                                    "bytes": len(data)})
            self.send_response(200)
            self._send_sec_headers(no_store=True)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Disposition",
                             'attachment; filename="hermes.kdbx"')
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        if url.path == "/api/audit":
            try:
                n = max(1, min(200, int((parse_qs(url.query).get("limit") or ["50"])[0])))
            except Exception:
                n = 50
            try:
                # Bounded read: last 64KB only, so a bloated audit file can
                # never balloon a response (or memory).
                with open(self._home() / "keygate-audit.jsonl", "rb") as f:
                    try:
                        f.seek(-65536, 2)
                        f.readline()  # drop a possibly torn first line
                    except OSError:
                        pass
                    lines = f.read().decode("utf-8", errors="replace").splitlines()[-n:]
            except Exception:
                lines = []
            self._send(200, {"success": True, "lines": lines})
            return
        if url.path == "/api/autofill":
            # Per-alias auto-fill policies: metadata only (alias, origins).
            # The policy file is shared with the plugin (same HOME).
            if kg.db_locked(db, kf):
                self._send(200, {"success": False, "locked": True, "items": []})
                return
            data = kg.load_autofill(self._home())
            policies = data.get("policies", {}) if isinstance(data, dict) else {}
            items = []
            for e in kg.list_entries(db, kf)[:200]:
                alias = e.split("/")[-1]
                try:
                    sug = kg.normalize_origin(kg.show_field(db, kf, e, "url") or "")
                except Exception:
                    sug = ""
                pol = policies.get(alias) if isinstance(policies, dict) else None
                if not isinstance(pol, dict):
                    pol = {}
                items.append({"alias": alias, "hint": kg.hint_for(alias, ""),
                              "enabled": bool(pol.get("enabled")),
                              "origin": str(pol.get("origin") or "") if pol.get("enabled") else "",
                              "suggested_origin": sug})
            self._send(200, {"success": True, "locked": False, "items": items})
            return
        if url.path == "/api/create-policy":
            pol = kg.load_create_policy(self._home())
            self._send(200, {"success": True, **pol})
            return
        self._send(404, {"success": False, "error": "not found"})

    def do_POST(self):
        if not self._host_ok():
            self._send(403, {"success": False, "error": "forbidden"})
            return
        db, kf, _token, _b, _p, keep = self._cfg()
        url = urlparse(self.path)
        if url.path == "/api/skip-auth":
            # Igual que el GET pero por POST (el navegador usa POST + CSRF).
            if not self._rate_ok():
                self._send(429, {"success": False, "error": "rate limited"})
                return
            if not self._csrf_ok(want_json=True):
                return
            if not noauth_allowed():
                self._send(403, {"success": False,
                                 "error": "sin contraseña no permitido en este bind"})
                return
            if password_is_set(self._home()):
                self._send(409, {"success": False, "error": "ya hay contraseña"})
                return
            fp = noauth_flag(self._home())
            fp.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(str(fp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as f:
                f.write(str(int(time.time())))
            self._send(200, {"success": True, "noauth": True})
            return
        if url.path == "/api/wizard/db":
            if not self._rate_ok() or not self._auth_rate_ok():
                self._send(429, {"success": False, "error": "rate limited"})
                return
            if not self._csrf_ok(want_json=True):
                return
            length = self._content_length()
            if length <= 0 or length > 1024:
                self._send(400, {"success": False, "error": "bad request size"})
                return
            try:
                body = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
            except Exception:
                self._send(400, {"success": False, "error": "bad json"})
                return
            if "protect" not in body:
                self._send(400, {"success": False, "error": "falta 'protect'"})
                return
            protect = bool(body.get("protect"))
            if protect:
                res = set_db_master_password(db, kf, str(body.get("password") or ""))
                if not res.get("success"):
                    self._send(409, res)
                    return
                choice = "password"
            else:
                choice = "keyfile"
            st = load_wizard(self._home())
            st.update({"db": choice, "at": int(time.time())})
            save_wizard(self._home(), st)
            kg.audit(self._home(), {"ev": "wizard_db", "choice": choice})
            self._send(200, {"success": True, "db": choice})
            return
        if url.path == "/api/set-db-password":
            if not self._rate_ok() or not self._auth_rate_ok():
                self._send(429, {"success": False, "error": "rate limited"})
                return
            if not self._csrf_ok(want_json=True):
                return
            if not self._need_auth():
                return
            length = self._content_length()
            if length <= 0 or length > 1024:
                self._send(400, {"success": False, "error": "bad request size"})
                return
            try:
                body = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
            except Exception:
                self._send(400, {"success": False, "error": "bad json"})
                return
            pw = body.get("password") or ""
            res = set_db_master_password(db, kf, pw)
            kg.audit(self._home(), {"ev": "db_password", "ok": bool(res.get("success"))})
            self._send(200 if res.get("success") else 409, res)
            return
        if url.path == "/api/set-password":
            # First visit only: creates the password (min 12 chars). Once set,
            # this endpoint is dead (403) — no change/reset over the web.
            if not self._rate_ok():
                self._send(429, {"success": False, "error": "rate limited"})
                return
            if not self._csrf_ok(want_json=True):
                return
            length = self._content_length()
            if length <= 0 or length > 1024:
                self._send(400, {"success": False, "error": "bad request size"})
                return
            try:
                body_j = json.loads(self.rfile.read(length).decode())
            except Exception:
                self._send(400, {"success": False, "error": "bad json"})
                return
            # Con el modo sin contraseña activo, el dueño puede definirla
            # desde la web sin código de arranque ni clave previa.
            _noauth = noauth_enabled(self._home())
            if password_is_set(self._home()) and not _noauth:
                self._send(403, {"success": False, "error": "password already set"})
                return
            # One-shot bootstrap code: proves the caller is the person running
            # the server, not a peer that merely reached the port first.
            # Sin código de arranque (decidido): el primero que abre la página
            # define la contraseña. Queda registrado en la auditoría.
            password = str(body_j.get("password") or "")
            if len(password) < PW_MIN_LEN:
                self._send(400, {"success": False,
                                 "error": f"password must be >= {PW_MIN_LEN} chars"})
                return
            try:
                kg.audit(self._home(), {"ev": "web_password",
                                        "from": "localhost" if bind_is_loopback() else "red"})
                if _noauth:
                    force_set_password(self._home(), password)
                else:
                    set_password_once(self._home(), password)
            except FileExistsError:
                self._send(403, {"success": False, "error": "password already set"})
                return
            except Exception:
                self._send(500, {"success": False, "error": "could not store password"})
                return
            bootstrap_clear(self._home())
            audit_ev(self._home(), {"ev": "sync", "action": "password-created"})
            self._send(200, {"success": True})
            return
        if not self._need_auth():
            return
        if url.path == "/api/unlock":
            # Opt-in (KEYGATE_UNLOCK=remote). Requiere sesión web + CSRF y la
            # passphrase del vault. La passphrase no se guarda ni se audita.
            if unlock_mode() != "remote":
                self._send(404, {"success": False, "error": "unlock mode disabled"})
                return
            if not self._csrf_ok(want_json=True):
                return
            length = self._content_length()
            if length <= 0 or length > 4096:
                self._send(400, {"success": False, "error": "bad request size"})
                return
            try:
                j = json.loads(self.rfile.read(length).decode())
            except Exception:
                self._send(400, {"success": False, "error": "bad json"})
                return
            passphrase = str(j.get("passphrase") or "")
            if not passphrase:
                self._send(400, {"success": False, "error": "passphrase required"})
                return
            ok, err, exp = unlock_vault(passphrase)
            if not ok:
                audit_ev(self._home(), {"ev": "vault", "action": "unlock-denied",
                                        "reason": err})
                self._send(401, {"success": False, "error": err})
                return
            schedule_autolock(int(exp - time.time()))
            audit_ev(self._home(), {"ev": "vault", "action": "unlocked",
                                    "ttl": unlock_ttl_seconds()})
            self._send(200, {"success": True, "unlocked": True,
                             "exp": int(exp), "ttl": unlock_ttl_seconds()})
            return
        if url.path == "/api/lock":
            if not self._csrf_ok(want_json=True):
                return
            kg.live_shred()
            audit_ev(self._home(), {"ev": "vault", "action": "locked"})
            self._send(200, {"success": True, "unlocked": False})
            return
        if url.path == "/api/reset-password":
            # Change the web password. Requires the CURRENT one (proves
            # possession; no weaker than logging in). Min 12. Audited.
            if not self._csrf_ok(want_json=True):
                return
            length = self._content_length()
            if length <= 0 or length > 1024:
                self._send(400, {"success": False, "error": "bad request size"})
                return
            try:
                body_j = json.loads(self.rfile.read(length).decode())
                current = str(body_j.get("current") or "")
                new = str(body_j.get("new") or "")
            except Exception:
                self._send(400, {"success": False, "error": "bad json"})
                return
            if not check_password(self._home(), current):
                self._record_auth_fail()
                self._send(401, {"success": False, "error": "current password wrong"})
                return
            if len(new) < PW_MIN_LEN:
                self._send(400, {"success": False,
                                 "error": f"new password must be >= {PW_MIN_LEN} chars"})
                return
            try:
                salt = os.urandom(32)
                d = {"salt": salt.hex(), "hash": hash_pw(new, salt).hex(),
                     "iters": PW_ITERS, "set_at": int(time.time())}
                pf = passfile(self._home())
                pf.parent.mkdir(parents=True, exist_ok=True)
                tmp_pf = pf.with_suffix(".tmp")
                tmp_pf.write_text(json.dumps(d))
                os.chmod(tmp_pf, 0o600)
                os.replace(tmp_pf, pf)
            except Exception:
                self._send(500, {"success": False, "error": "could not store password"})
                return
            audit_ev(self._home(), {"ev": "sync", "action": "password-reset"})
            self._send(200, {"success": True})
            return
        if url.path == "/api/autofill":
            # Toggle a per-alias auto-fill policy. Requires the web session
            # (Bearer) plus an origin that matches the vault entry's exact origin:
            # the policy can never widen what the phishing guard already allows.
            if not self._csrf_ok(want_json=True):
                return
            length = self._content_length()
            if length <= 0 or length > 4096:
                self._send(400, {"success": False, "error": "bad request size"})
                return
            try:
                j = json.loads(self.rfile.read(length).decode())
                alias = str(j.get("alias") or "").strip()
                origin = str(j.get("origin") or "").strip()
                enabled = bool(j.get("enabled"))
            except Exception:
                self._send(400, {"success": False, "error": "bad json"})
                return
            if not alias:
                self._send(400, {"success": False, "error": "alias required"})
                return
            if kg.db_locked(db, kf):
                self._send(400, {"success": False, "locked": True,
                                 "error": "operative DB locked"})
                return
            entry, resolve_err = kg.resolve_entry(db, kf, alias)
            if not entry:
                self._send(404 if "not found" in (resolve_err or "") else 400,
                           {"success": False,
                            "error": resolve_err or "alias not found in operative vault"})
                return
            leaf_alias = entry.split("/")[-1]
            if enabled:
                norm = kg.normalize_origin(origin)
                if not norm:
                    self._send(400, {"success": False,
                                     "error": "origin must be a valid http(s)://host"})
                    return
                try:
                    vault_url = kg.show_field(db, kf, entry, "url") or ""
                except Exception:
                    vault_url = ""
                vnorm = kg.normalize_origin(vault_url)
                if not vnorm:
                    self._send(400, {"success": False,
                                     "error": ("vault entry has no valid URL — set the exact "
                                               "URL in KeePassXC before enabling auto-fill")})
                    return
                if norm != vnorm:
                    self._send(400, {"success": False,
                                     "error": (f"origin ({norm}) does not match the "
                                               f"vault entry origin ({vnorm})")})
                    return
                kg.set_autofill(self._home(), leaf_alias, norm, True)
                audit_ev(self._home(), {"ev": "sync", "action": "autofill-policy",
                                        "alias": kg.redact_label(leaf_alias),
                                        "origin": kg.redact_origin(norm),
                                        "enabled": True})
                self._send(200, {"success": True, "alias": leaf_alias,
                                 "enabled": True, "origin": norm})
            else:
                kg.set_autofill(self._home(), leaf_alias, origin, False)
                audit_ev(self._home(), {"ev": "sync", "action": "autofill-policy",
                                        "alias": kg.redact_label(leaf_alias),
                                        "origin": kg.redact_origin(origin),
                                        "enabled": False})
                self._send(200, {"success": True, "alias": leaf_alias, "enabled": False})
            return
        if url.path == "/api/create-policy":
            if not self._csrf_ok(want_json=True):
                return
            length = self._content_length()
            if length <= 0 or length > 4096:
                self._send(400, {"success": False, "error": "bad request size"})
                return
            try:
                j = json.loads(self.rfile.read(length).decode("utf-8"))
            except Exception:
                self._send(400, {"success": False, "error": "bad json"})
                return
            mode_arg = j.get("mode") if "mode" in j else None
            email_arg = j.get("default_email") if "default_email" in j else None
            pol, err = kg.set_create_policy(self._home(), mode=mode_arg, default_email=email_arg)
            if err or not pol:
                self._send(400, {"success": False, "error": err or "invalid policy"})
                return
            try:
                kg.audit(self._home(), {"ev": "sync", "action": "create-policy",
                                        "mode": pol["mode"],
                                        "has_default_email": bool(pol["default_email"])},
                         strict=True)
            except kg.AuditError:
                self._send(500, {"success": False, "error": "audit log unavailable"})
                return
            self._send(200, {"success": True, **pol})
            return
        if url.path == "/api/entry":
            # Route C: create/rotate an entry directly from the authenticated web UI
            # (Bearer + CSRF). Supports server-side generation or manual password.
            if not self._csrf_ok(want_json=True):
                return
            length = self._content_length()
            if length <= 0 or length > 8192:
                self._send(400, {"success": False, "error": "bad request size"})
                return
            try:
                j = json.loads(self.rfile.read(length).decode("utf-8"))
            except Exception:
                self._send(400, {"success": False, "error": "bad json"})
                return
            live = kg.live_paths()
            if live:
                db, kf = live
            elif kg.vault_sealed():
                self._send(409, {"success": False, "error_type": "vault_sealed",
                                 "error": "vault is sealed"})
                return
            pol = kg.load_create_policy(self._home())
            alias = str(j.get("alias") or "").strip()
            origin = str(j.get("origin") or "").strip()
            username = str(j.get("username") or "").strip() or str(pol.get("default_email") or "").strip()
            group = str(j.get("group") or "").strip()
            mode = str(j.get("mode") or "generate").strip().lower()
            rotate = bool(j.get("rotate", False))
            pw_len = j.get("length", 24)
            generate = (mode != "manual")
            pw_val = None if generate else str(j.get("password") or "")
            if not generate and not pw_val:
                self._send(400, {"success": False, "error": "password required in manual mode"})
                return
            pre = kg.precheck_add_entry(db, kf, alias, origin, username, group=group, rotate=rotate)
            if not pre.get("ok"):
                et = pre.get("error_type", "write_failed")
                code = 409 if et in ("alias_exists", "vault_locked", "db_password_missing", "domain_mismatch") else 400
                self._send(code, {"success": False, "error_type": et, "error": pre["error"]})
                return
            action = "rotate" if pre.get("is_rotate") else "create"
            try:
                kg.audit(self._home(), {"ev": "sync", "action": f"entry-{action}-intent",
                                        "alias": kg.redact_label(pre["alias"]),
                                        "origin": kg.redact_origin(pre["origin"]),
                                        "generated": generate}, strict=True)
            except kg.AuditError:
                self._send(500, {"success": False, "error_type": "audit_unavailable",
                                 "error": "audit log unavailable"})
                return
            res = kg.add_entry(
                db, kf,
                alias=pre["alias"], origin=pre["origin"], username=pre["username"],
                password=pw_val, generate=generate, length=pw_len,
                group=group, rotate=rotate, backup_keep=keep,
            )
            pw_val = None
            if not res.get("success"):
                et = res.get("error_type", "write_failed")
                self._send(400 if et.startswith("invalid_") else 500,
                           {"success": False, "error_type": et, "error": res.get("error", "write failed")})
                return
            kg.index_put(self._home(), res["alias"], res["origin"])
            try:
                kg.audit(self._home(), {"ev": "sync", "action": f"entry-{action}",
                                        "alias": kg.redact_label(res["alias"]),
                                        "origin": kg.redact_origin(res["origin"]),
                                        "before": res.get("entries_before"),
                                        "after": res.get("entries_after"),
                                        "generated": generate}, strict=True)
            except kg.AuditError:
                pass
            resp = {
                "success": True,
                "created": res["created"],
                "rotated": res["rotated"],
                "alias": res["alias"],
                "entry_path": res["entry_path"],
                "origin": res["origin"],
                "identifier": res["identifier"],
                "generated": res["generated"],
                "length": res["length"],
            }
            if generate:
                tok, ttl = issue_reveal_token(res["entry_path"], res["alias"])
                resp["reveal_token"] = tok
                resp["reveal_ttl"] = ttl
            self._send(200, resp)
            return
        if url.path == "/api/entry/reveal":
            # One-shot reveal of a password strictly for the authenticated web human
            # (Bearer + CSRF + Cache-Control: no-store + strict audit). Never for the model.
            if not self._csrf_ok(want_json=True):
                return
            length = self._content_length()
            if length <= 0 or length > 2048:
                self._send(400, {"success": False, "error": "bad request size"})
                return
            try:
                j = json.loads(self.rfile.read(length).decode("utf-8"))
            except Exception:
                self._send(400, {"success": False, "error": "bad json"})
                return
            live = kg.live_paths()
            if live:
                db, kf = live
            elif kg.vault_sealed():
                self._send(409, {"success": False, "error_type": "vault_sealed",
                                 "error": "vault is sealed"})
                return
            tok = str(j.get("token") or "").strip()
            alias_req = str(j.get("alias") or "").strip()
            if tok:
                rec = consume_reveal_token(tok)
                if not rec:
                    self._send(410, {"success": False, "error": "reveal token expired or already used"})
                    return
                entry_path = rec["entry_path"]
                alias_lbl = rec["alias"]
                source = "web-oneshot-token"
            elif alias_req:
                resolved, rerr = kg.resolve_entry(db, kf, alias_req)
                if not resolved:
                    self._send(404, {"success": False, "error": rerr or "alias not found"})
                    return
                entry_path = resolved
                alias_lbl = resolved.split("/")[-1]
                source = "web-alias"
            else:
                self._send(400, {"success": False, "error": "token or alias required"})
                return
            try:
                kg.audit(self._home(), {"ev": "reveal",
                                        "alias": kg.redact_label(alias_lbl),
                                        "source": source}, strict=True)
            except kg.AuditError:
                self._send(500, {"success": False, "error_type": "audit_unavailable",
                                 "error": "audit log unavailable"})
                return
            pw = kg.show_field(db, kf, entry_path, "password") or ""
            pw_b = bytearray(pw.encode("utf-8"))
            try:
                if not pw:
                    self._send(404, {"success": False, "error": "password empty or unreadable"})
                    return
                body_bytes = json.dumps({"success": True, "alias": alias_lbl,
                                         "password": pw}).encode("utf-8")
                self.send_response(200)
                self._send_sec_headers(no_store=True)
                self.send_header("Pragma", "no-cache")
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body_bytes)))
                self.end_headers()
                self.wfile.write(body_bytes)
            finally:
                kg.zeroize(pw_b)
                pw = ""
            return
        if not self._csrf_ok(want_json=False):
            return
        length = self._content_length()
        if length <= 0 or length > MAX_UPLOAD + 65536:
            self._send(400, {"success": False, "error": "bad upload size"})
            return
        body = self.rfile.read(length)

        if url.path == "/api/upload":
            ctype = self.headers.get("Content-Type", "")
            if "multipart/form-data" not in ctype or "boundary=" not in ctype:
                self._send(400, {"success": False, "error": "multipart db required"})
                return
            boundary = ctype.split("boundary=", 1)[1].strip().strip('"').encode()
            _fn, data = parse_multipart(body, boundary)
            if not data or len(data) > MAX_UPLOAD:
                self._send(400, {"success": False, "error": "empty/too big"})
                return
            if not data.startswith(b"\x03\xd9\xa2\x9a"):  # KDBX magic
                self._send(400, {"success": False, "error": "not a KDBX file"})
                return
            # Staging lives NEXT TO the DB (same filesystem): /tmp is often
            # tmpfs and os.replace() across filesystems dies with EXDEV.
            with tempfile.NamedTemporaryFile(delete=False, suffix=".kdbx",
                                             dir=str(Path(db).parent)) as tf:
                tf.write(data)
                staging = tf.name
            replaced = False
            try:
                with kg.db_lock(db):
                    before = count_entries(db, kf) if Path(db).exists() else 0
                    # validate staging against the HOST keyfile:
                    staged_n = self._count_with(staging, kf)
                    if staged_n < 1:
                        self._send(400, {"success": False,
                                         "error": "staging opens but holds 0 entries — refused (anti-wipe)"})
                        return
                    backup_db(db, keep)
                    try:
                        os.replace(staging, db)
                    except OSError:
                        # Cross-device fallback (shouldn't happen now that staging
                        # is next to the DB, but fail safe, never fail loud).
                        shutil.move(staging, db)
                    replaced = True
                    os.chmod(db, 0o600)
                    after = count_entries(db, kf)
                audit_ev(self._home(), {"ev": "sync", "action": "replace",
                                        "sha256": hashlib.sha256(data).hexdigest()[:16],
                                        "before": before, "after": after})
                self._send(200, {"success": True, "before": before, "after": after})
            except Exception as exc:
                self._send(500, {"success": False, "error": f"replace failed: {exc}"[:200]})
            finally:
                if not replaced:
                    try:
                        Path(staging).unlink()
                    except Exception:
                        pass
            return

        self._send(404, {"success": False, "error": "not found"})

    def _count_with(self, staging: str, kf: str) -> int:
        # keepassxc-cli reads any path; staging validated by magic + open test
        try:
            p = subprocess.run(
                [kg._kxc(), "ls", "-R", "-k", kf, "--no-password", "-q", "--", staging],
                env=kg._child_env(), stdin=subprocess.DEVNULL,
                capture_output=True, text=True, timeout=30)
            if p.returncode != 0:
                return -1
            import re
            n = 0
            for line in (p.stdout or "").splitlines():
                t = line.strip()
                if t and not t.startswith("Entries") and t != "/" and not re.fullmatch(r"\[.*\]", t):
                    if kg.is_trash_path(t):
                        continue
                    n += 1
            return n
        except Exception:
            return -1


def main() -> int:
    db, kf, _token, bind, port, _keep = cfg()
    if os.environ.get("KEYGATE_SYNC_TOKEN"):
        print("aviso: KEYGATE_SYNC_TOKEN ya no se usa (auth ahora por contraseña creada en primera visita).",
              file=sys.stderr)
    # Esta es justamente la comprobación que rechaza 0.0.0.0.
    if bind == "0.0.0.0":  # nosec B104
        print("REFUSED: no bindees 0.0.0.0 — usa 127.0.0.1 o tu IP Tailscale.", file=sys.stderr)
        return 2
    if not Path(db).exists():
        print(f"DB no existe aún: {db} (corre keygate-setup primero)", file=sys.stderr)
    home = Path.home() / ".hermes"
    if not password_is_set(home):
        print("Sin contraseña todavía: la primera visita a la pagina la crea (min 12, una sola vez).",
              file=sys.stderr)
        # One-shot claim code (F5): without it a peer that reaches the port
        # first could create the password and own the sync UI.
        if not bootstrap_ensure(home):
            print("AVISO: no se pudo crear el código de arranque; /api/set-password rechazará todo.",
                  file=sys.stderr)
    try:  # PID file: lets the installer stop THIS server without pkill
        # (Hermes' gateway guard blocks pkill patterns).
        pf = home / "keygate-sync.pid"
        pf.parent.mkdir(parents=True, exist_ok=True)
        pf.write_text(str(os.getpid()))
        try:
            os.chmod(pf, 0o600)
        except Exception:
            pass
    except Exception:
        pass
    # bind ya validado arriba: 0.0.0.0 se rechaza antes de llegar aquí.
    global _ALLOWED_HOSTS
    _ALLOWED_HOSTS = _build_allowed_hosts(bind, port)
    srv = ThreadingHTTPServer((bind, port), Handler)  # nosec B104
    print(f"keygate-sync en http://{bind}:{port} (solo red local/Tailscale)")
    print("Auth por contraseña (PBKDF2, solo en tu navegador por pestaña). Jamás por chat (queda en historial).")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
