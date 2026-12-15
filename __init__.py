"""hermes-keygate plugin: blind KeePassXC injector (Plan A thin adapter).

- SecretSource `keepass` (mapped, scheme kpx://) for API keys at startup.
  Refs: kpx://alias/password|username|totp|url. Operative DB is keyfile-only
  (--no-password), so Hermes NEVER receives a master password.
- Tools the model sees (metadata or ok only, never secrets):
  - keygate_search(query) -> [{alias, hint}] redacted
  - keygate_request_fill(alias, origin) -> approval via clarify, then
    server-side resolve + supervised CDP fill, returns {ok, filled_fields}
  - keygate_status() -> {unlocked, entries} (counts only)
  - keygate_session_ensure(domain, ttl) / keygate_session_invalidate(domain)
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

# The plugin loader does not put our directory on sys.path (errors.log:
# "Failed to load plugin 'keygate': No module named 'keygate_lib'"), so pin
# it explicitly before importing our sibling module.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from typing import Dict, List, Optional

from agent.secret_sources.base import (
    ErrorKind,
    FetchResult,
    SecretSource,
    is_valid_env_name,
    run_secret_cli,
)

import keygate_lib as kg


# ---------------------------------------------------------- SecretSource ---

class KeepassSource(SecretSource):
    name = "keepass"
    label = "KeePassXC (keygate)"
    shape = "mapped"
    scheme = "kpx"

    def config_schema(self) -> dict:
        return {
            "enabled": {"description": "Master switch", "default": False},
            "db_path": {"description": "Operative hermes.kdbx path", "default": kg.DEFAULT_DB},
            "keyfile": {"description": "Keyfile for operative DB (keyfile-only, no master)", "default": kg.DEFAULT_KEYFILE},
            "env": {"description": "Map ENV_VAR -> kpx://alias/field", "default": {}},
            "timeout_seconds": {"description": "Fetch budget", "default": 30},
        }

    def remediation(self, kind, cfg: dict) -> str:
        if kind == ErrorKind.NOT_CONFIGURED:
            return "Set secrets.keepass.db_path/keyfile/env; unlock hermes.kdbx in KeePassXC first."
        if kind in (ErrorKind.AUTH_FAILED, ErrorKind.AUTH_EXPIRED):
            return "Operative DB locked or keyfile wrong — unlock hermes.kdbx locally (1 click, keyfile-only)."
        if kind == ErrorKind.BINARY_MISSING:
            return "apt install keepassxc (provides keepassxc-cli)."
        return super().remediation(kind, cfg)

    def fetch(self, cfg: dict, home_path: Path) -> FetchResult:
        result = FetchResult()
        cfg = cfg if isinstance(cfg, dict) else {}
        refs = cfg.get("env") or {}
        if not isinstance(refs, dict) or not refs:
            return result.fail("secrets.keepass.enabled but secrets.keepass.env is empty.",
                               ErrorKind.NOT_CONFIGURED)
        db, kf = kg.cfg_paths(cfg)
        if not Path(db).is_file():
            return result.fail(f"operative DB not found: {db}", ErrorKind.NOT_CONFIGURED)
        if not Path(kf).is_file():
            return result.fail("keyfile not found — create ~/.keepass-agent.key first.",
                               ErrorKind.NOT_CONFIGURED)
        valid: Dict[str, tuple] = {}
        for name, ref in refs.items():
            if not is_valid_env_name(name):
                result.warnings.append(f"Skipping {name!r}: bad env name")
                continue
            parsed = kg.parse_kpx_ref(ref) if isinstance(ref, str) else None
            if not parsed:
                result.warnings.append(f"Skipping {name!r}: want kpx://alias/field")
                continue
            valid[name] = parsed
        if not valid:
            return result.fail("no valid kpx:// references.", ErrorKind.REF_INVALID)
        if kg.db_locked(db, kf):
            return result.fail("operative DB locked — unlock hermes.kdbx locally first.",
                               ErrorKind.AUTH_EXPIRED)
        secrets: Dict[str, str] = {}
        for name, (alias, field) in valid.items():
            try:
                # kxc_auth() drops --no-password when a DB master password is
                # configured. This helper path cannot feed the password on
                # stdin, so it fails closed (warns "not found/locked"): prefer
                # alias fills over kpx:// references on password-protected DBs.
                proc = run_secret_cli(
                    ["keepassxc-cli", "show", *kg.kxc_auth(kf), "-q",
                     *([] if field != "totp" else ["-t"]), "-s",
                     *([] if field == "totp" else ["-a", _attr(field)]),
                     "--", db, alias],
                    allow_env=(), timeout=30.0)
            except RuntimeError as exc:
                result.warnings.append(f"{name}: helper failed ({exc})")
                continue
            if proc.returncode != 0:
                result.warnings.append(f"{name}: alias {alias!r} not found/locked")
                continue
            val = (proc.stdout or "").strip()
            if not val:
                result.warnings.append(f"{name}: empty value")
                continue
            secrets[name] = val
            _burn(proc.stdout)
        result.secrets = secrets
        return result


def _attr(field: str) -> str:
    return {"username": "UserName", "url": "URL", "password": "Password"}.get(field, "Password")


def _burn(s: str) -> None:
    try:
        b = bytearray(s.encode("utf-8"))
        kg.zeroize(b)
        del b
    except Exception:
        pass


# ------------------------------------------------------------------ tools ---

def _plug_cfg() -> dict:
    try:
        from hermes_cli.config import load_config_readonly
        sec = (load_config_readonly().get("secrets") or {}).get("keepass") or {}
        return sec if isinstance(sec, dict) else {}
    except Exception:
        return {}


def _effective_vault_paths(cfg: dict):
    """Rutas operativas: sesión desbloqueada en tmpfs o cfg; error si está sellado."""
    db, kf = kg.cfg_paths(cfg)
    live = kg.live_paths()
    if live:
        return live, None
    if kg.vault_sealed():
        return None, {"success": False, "locked": True, "error_type": "vault_sealed",
                      "error": ("vault cifrado en reposo: pide a la persona que ejecute "
                                "`scripts/keygate-vault open -- <comando>` y teclee la passphrase")}
    return (db, kf), None


def _vault_sync(cfg: Optional[dict]) -> bool:
    """May keygate mirror logins into Hermes' native vault? Default: NO.

    With the plugin installed, login work belongs to keygate: the native vault
    stays out of the credential path. Opt in with plugin config
    ``vault_sync: true`` or ``KEYGATE_VAULT_SYNC=1``.
    """
    env = os.environ.get("KEYGATE_VAULT_SYNC", "").strip().lower()
    if env in ("1", "true", "yes", "on"):
        return True
    if isinstance(cfg, dict):
        v = cfg.get("vault_sync")
        if isinstance(v, bool):
            return v
        if isinstance(v, str):
            return v.strip().lower() in ("1", "true", "yes", "on")
    return False


def _store_mode(cfg: Optional[dict]) -> str:
    """Where keygate keeps the secret, if anywhere.

    ``live``   (default) no copy: every fill resolves from hermes.kdbx.
    ``mirror`` encrypted copy in keygate's own store (key, or key+passphrase),
               so a fill works while KeePassXC is closed.
    """
    env = os.environ.get("KEYGATE_STORE_MODE", "").strip().lower()
    if env in ("live", "mirror"):
        return env
    if isinstance(cfg, dict):
        v = str(cfg.get("store_mode") or "").strip().lower()
        if v in ("live", "mirror"):
            return v
    return "live"


def _home() -> Path:
    try:
        from hermes_constants import get_hermes_home
        return Path(get_hermes_home())
    except Exception:
        return Path.home() / ".hermes"


def _channel_diag() -> dict:
    """How could we reach the human? Booleans + platform only, never secrets
    or full session keys. Lets remote debugging happen via chat paste."""
    d: dict = {"session": False, "platform": None, "cron": False,
               "single_query": False, "gateway": False,
               "interactive_cli": False, "notify_cb": False}
    try:
        from tools import approval_context as _ctx
        try:
            d["session"] = bool(_ctx.get_current_session_key())
        except Exception:
            pass
        try:
            d["platform"] = str(_ctx._get_session_platform())
        except Exception:
            pass
        for k, fn in (("cron", "_is_cron_approval_context"),
                      ("single_query", "_is_single_query_approval_context"),
                      ("gateway", "_is_gateway_approval_context"),
                      ("interactive_cli", "_is_interactive_cli")):
            try:
                d[k] = bool(getattr(_ctx, fn)())
            except Exception:
                pass
        if d["gateway"] and d["session"]:
            try:
                from tools import approval as _a
                d["notify_cb"] = bool(_a._gateway_notify_cb(_ctx.get_current_session_key()))
            except Exception:
                pass
    except Exception:
        pass
    return d


REMOTE_VERSION_URL = ("https://raw.githubusercontent.com/Elnegraso23/"
                        "hermes-keygate/main/plugin.yaml")
VERSION_CHECK_TTL = 24 * 3600  # re-check GitHub at most once a day
VERSION_CHECK_TIMEOUT = 10


def _parse_version(text: str):
    """'0.3.0' -> (0, 3, 0). None when not parseable (never crash on it)."""
    try:
        parts = str(text or "").strip().strip('"').strip("'").split(".")
        return tuple(int(p) for p in parts[:3])
    except Exception:
        return None


def _remote_version(home) -> dict:
    """Latest published version from GitHub, cached 24h.

    Public GET of plugin.yaml on main (no secrets, no user data, stdlib
    urllib, 10s timeout). Offline/failure -> {"remote_version": "unknown"}:
    the tool reports, never breaks. Cache lives next to the audit log.
    """
    from pathlib import Path as _P
    cache = _P(home) / "keygate-version-check.json"
    now = 0
    try:
        import time as _t
        now = int(_t.time())
    except Exception:
        pass
    try:
        d = json.loads(cache.read_text())
        if d.get("remote_version") and now and now - int(d.get("checked_at", 0)) < VERSION_CHECK_TTL:
            return {"remote_version": d["remote_version"],
                    "remote_checked_at": int(d.get("checked_at", 0)),
                    "remote_cached": True}
    except Exception:
        pass
    out = {"remote_version": "unknown", "remote_checked_at": now, "remote_cached": False}
    try:
        import urllib.request as _u
        req = _u.Request(REMOTE_VERSION_URL,
                         headers={"User-Agent": "hermes-keygate/version-check"})
        # URL constante https, sin entrada del usuario: no hay SSRF posible.
        with _u.urlopen(req, timeout=VERSION_CHECK_TIMEOUT) as r:  # nosec B310
            body = r.read(4096).decode("utf-8", errors="replace")
        for line in body.splitlines():
            if line.strip().startswith("version:"):
                out["remote_version"] = line.split(":", 1)[1].strip().strip('"').strip("'")
                break
    except Exception:
        return out  # offline or GitHub down: unknown, tool still answers
    try:
        cache.write_text(json.dumps({"remote_version": out["remote_version"],
                                     "checked_at": now}))
        try:
            os.chmod(cache, 0o600)
        except Exception:
            pass
    except Exception:
        pass
    return out


def _find_repo():
    """Clon actual (misma autodetección que scripts/keygate-update)."""
    from pathlib import Path as _P
    for cand in (Path.home() / "hermes-keygate",
                 Path.home() / "Projects" / "github" / "hermes-keygate"):
        if (cand / ".git").is_dir():
            return cand
    return None


def _version_info() -> dict:
    """Installed vs published version for Hermes: update notices + changelog.
    Updates never touch vaults (enforced in scripts/keygate-update)."""
    here = Path(__file__).resolve().parent
    home = _home()
    info: dict = {"installed_version": "unknown", "installed_commit": "unknown",
                  "repo_head": None, "repo_version": None,
                  "remote_version": "unknown", "remote_cached": False,
                  "update_available": False, "update_hint": "", "changelog": []}
    try:
        for line in (here / "plugin.yaml").read_text().splitlines():
            if line.strip().startswith("version:"):
                info["installed_version"] = line.split(":", 1)[1].strip().strip('"')
    except Exception:
        pass
    try:
        info["installed_commit"] = (here / ".installed_commit").read_text().strip()[:12]
    except Exception:
        pass
    repo = _find_repo()
    try:
        import subprocess as _sp
        head = ""
        if repo is not None:
            head = _sp.run(["git", "-C", str(repo), "rev-parse", "HEAD"],
                           capture_output=True, text=True, timeout=10).stdout.strip()
        if head:
            info["repo_head"] = head[:12]
            for line in (repo / "plugin.yaml").read_text().splitlines():
                if line.strip().startswith("version:"):
                    info["repo_version"] = line.split(":", 1)[1].strip().strip('"')
            inst = info["installed_commit"]
            if inst and inst != "unknown" and not head.startswith(inst):
                info["update_available"] = True
                log = _sp.run(["git", "-C", str(repo), "log", "--format=%s",
                               f"{inst}..HEAD", "--max-count=5"],
                              capture_output=True, text=True, timeout=10).stdout
                info["changelog"] = [l for l in log.splitlines() if l.strip()][:5]
            elif (info["repo_version"] and info["installed_version"] != "unknown"
                    and info["repo_version"] != info["installed_version"]):
                info["update_available"] = True
    except Exception:
        pass
    # Remote check: works with NO local clone (the normal case).
    remote = _remote_version(home)
    info.update(remote)
    inst_v = _parse_version(info["installed_version"])
    rem_v = _parse_version(info["remote_version"])
    if inst_v and rem_v and rem_v > inst_v:
        info["update_available"] = True
    if info["update_available"]:
        info["update_hint"] = ("run scripts/keygate-update from your clone "
                               "(or bash scripts/keygate-install.sh to reinstall); "
                               "takes effect next chat session")
    return info


def register(ctx):
    ctx.register_secret_source(KeepassSource())
    try:
        from pathlib import Path as _P
        _base = _P(__file__).resolve().parent / "skills"
        # register_skill quiere el ARCHIVO SKILL.md, no el directorio
        # (con el dir, exists() pasa pero leer revienta con Errno 21).
        ctx.register_skill("keygate-default", _base / "keygate-default" / "SKILL.md")
        ctx.register_skill("keygate-install", _base / "keygate-install" / "SKILL.md")
    except Exception as exc:
        # Visible, no silencioso: sin skills/ el agente queda sin
        # instrucciones (pasó de verdad: el instalador no copiaba skills/).
        import logging as _logging
        _logging.getLogger(__name__).warning("keygate skills no registrados (%s): "
                                             "reinstala con skills/ incluido", exc)
    try:
        _vi = _version_info()
        if _vi.get("update_available"):
            import logging as _logging
            _logging.getLogger(__name__).warning(
                "keygate update available: installed %s (%s) -> repo %s (%s). "
                "Run scripts/keygate-update. Updates never touch .kdbx/.key. %s",
                _vi.get("installed_version"), _vi.get("installed_commit"),
                _vi.get("repo_version"), _vi.get("repo_head"),
                "; ".join(_vi.get("changelog", []))[:300])
    except Exception:
        pass

    # ---- keygate_search: redacted metadata only ----
    def h_search(params, **kw):
        del kw
        cfg = _plug_cfg()
        paths, err = _effective_vault_paths(cfg)
        if err:
            return json.dumps(err)
        db, kf = paths
        q = str((params or {}).get("query") or "").strip().lower()
        if kg.db_locked(db, kf):
            return json.dumps({"success": False, "locked": True,
                               "error_type": "db_locked",
                               "error": "operative DB locked — unlock hermes.kdbx locally"})
        out = []
        for entry in kg.list_entries(db, kf):
            alias = entry.split("/")[-1]
            if q and q not in alias.lower() and q not in entry.lower():
                continue
            out.append({"alias": alias, "hint": kg.hint_for(alias, ""),
                        "group": entry.rsplit("/", 1)[0] if "/" in entry else ""})
        return json.dumps({"success": True, "items": out[:50], "count": len(out)})

    ctx.register_tool(
        name="keygate_search",
        toolset="keygate",
        schema={"name": "keygate_search",
                "description": ("Search operative KeePass aliases. Returns redacted hints "
                                "{alias, hint} only — never passwords. Use alias with "
                                "keygate_request_fill after user approval."),
                "parameters": {"type": "object",
                               "properties": {"query": {"type": "string"}},
                               "required": []}},
        handler=h_search)

    # ---- keygate_request_fill: clarify approval + server-side CDP fill ----
    def _browser_transport():
        """Where would a fill's bytes go? Hostname class ONLY (local vs
        cloud) — never the CDP URL (it can carry tokens). Driven by the
        live supervisor registry; headless sessions report {"live": False}.
        Local Chromium = bytes stay on this machine; cloud = they transit
        the provider (model still never sees them)."""
        from urllib.parse import urlparse as _up
        try:
            from tools.browser_supervisor import SUPERVISOR_REGISTRY as _reg
        except Exception:
            return {"live": False, "transport": "unknown"}
        found = set()
        try:
            items = list((_reg._by_task or {}).items())
        except Exception:
            items = []
        for _tid, sup in items:
            try:
                if getattr(sup, "closed", False):
                    continue
                th, lp = getattr(sup, "_thread", None), getattr(sup, "_loop", None)
                if not (th is not None and th.is_alive() and lp is not None and lp.is_running()):
                    continue
                host = (_up(str(getattr(sup, "cdp_url", ""))).hostname or "").lower()
                if host in ("127.0.0.1", "localhost", "::1"):
                    found.add("local")
                elif host:
                    found.add("cloud")
            except Exception:
                continue
        if not found:
            return {"live": False, "transport": "none"}
        if found == {"local"}:
            return {"live": True, "transport": "local"}
        return {"live": True, "transport": "cloud"}

    def _preflight_tab(task_id: str, origin: str, db: str, kf: str, entry: str):
        """Return None when a LIVE supervised tab is already on the bound
        origin (approval may proceed), else a ready-made error dict —
        WITHOUT prompting.

        An approval must always mean an imminent fill. Burning one on a dead
        tab (new-tab-page, loading, wrong site) is a UX bug AND trains the
        user to click Accept blindly. Metadata only (URL field), no secrets.

        Two hard rules learned the expensive way:
        - `_current_page_origin` may return a STALE cached origin from a dead
          session, so origin match alone is not enough: require a live
          supervisor from SUPERVISOR_REGISTRY.
        - NEVER create a browser session from a probe (cloud backends bill
          session creation). Existing supervisors only.
        """
        want = kg.normalize_origin(origin)
        if not want:
            return {"success": False, "error_type": "domain_mismatch",
                    "error": "origin must be a valid http(s)://host URL — refused BEFORE approval"}
        entry_url = kg.show_field(db, kf, entry, "url") or ""
        bound = kg.normalize_origin(entry_url)
        if not bound:
            return {"success": False, "error_type": "domain_mismatch",
                    "error": ("entry has no valid URL in KeePass — set the exact login URL "
                              "in KeePassXC first. No approval was spent.")}
        if want != bound:
            return {"success": False, "error_type": "domain_mismatch",
                    "error": (f"vault URL ({bound}) != requested origin ({want}) — refused "
                              "BEFORE approval (phishing guard). No approval was spent.")}
        try:
            from tools.browser_vault_tool import _current_page_origin
            from tools.browser_supervisor import SUPERVISOR_REGISTRY
        except Exception:
            return None  # cannot probe: let the fill decide (legacy behavior)
        try:
            from tools.browser_tool import _last_session_key
        except Exception:
            def _last_session_key(tid):
                return tid or "default"
        cands = []
        for cand in (task_id, _last_session_key(task_id or "default"),
                     "default", _last_session_key("default")):
            cand = cand or "default"
            if cand not in cands:
                cands.append(cand)
        live_origin = None
        try:
            reg = SUPERVISOR_REGISTRY or {}
        except Exception:
            reg = {}
        for cand in cands:
            try:
                sup = reg.get(cand) if hasattr(reg, "get") else None
            except Exception:
                sup = None
            if not sup:
                continue
            try:
                if getattr(sup, "closed", False):
                    continue
                page = _current_page_origin(cand)
            except Exception:
                continue
            if page:
                live_origin = page
                break
        if not live_origin:
            return {"success": False, "error_type": "page_not_ready",
                    "error": ("no live supervised browser tab found — open the login "
                              "in the agent browser (browser_navigate) and retry. "
                              "No approval was spent."),
                    "hint": "navigate + snapshot first, fill second"}
        pl = str(live_origin).lower()
        if pl in ("", "about:blank") or pl.startswith(("chrome://", "about:", "edge://", "brave://")):
            return {"success": False, "error_type": "page_not_ready", "page": live_origin,
                    "error": (f"live tab is on {live_origin!r}, not a login page — navigate to {bound} "
                              "and retry. No approval was spent."),
                    "hint": "navigate + snapshot first, fill second"}
        live_norm = kg.normalize_origin(live_origin)
        if not live_norm or live_norm != bound:
            return {"success": False, "error_type": "domain_mismatch", "page": live_origin,
                    "error": (f"live tab is on {live_origin!r}, fill is bound to {bound} — refused "
                              "BEFORE approval (phishing guard). No approval was spent.")}
        return None

    def h_fill(params, **kw):
        params = params or {}
        alias = str(params.get("alias") or "").strip()
        origin = str(params.get("origin") or "").strip()
        if not alias or not origin:
            return json.dumps({"success": False, "error": "alias and origin required"})
        cfg = _plug_cfg()
        db, kf = kg.cfg_paths(cfg)
        live = kg.live_paths()
        if live:
            # Sesión desbloqueada por el panel (modo remote): el sync dejó el
            # vault descifrado en tmpfs y su caducidad en el estado.
            db, kf = live
        elif kg.vault_sealed():
            # Vault cifrado en reposo (keygate-vault seal): el agente NO puede
            # desbloquearlo — la passphrase la teclea la persona. Error claro y
            # sin secretos, para que no reintente en bucle.
            return json.dumps({"success": False, "locked": True,
                               "error_type": "vault_sealed",
                               "error": ("vault cifrado en reposo: pide a la persona que "
                                         "ejecute `scripts/keygate-vault open -- <comando>` "
                                         "y teclee la passphrase; luego reintenta")})
        if kg.db_locked(db, kf):
            return json.dumps({"success": False, "locked": True,
                               "error_type": "db_locked",
                               "error": "operative DB locked — unlock hermes.kdbx locally"})

        # 0) Pre-flight BEFORE any prompt: tab must already be bound.
        match, resolve_err = kg.resolve_entry(db, kf, alias)
        if not match:
            return json.dumps({"success": False,
                               "error": resolve_err or "alias not found in operative vault"})
        pre = _preflight_tab(kw.get("task_id") or params.get("task_id") or "default",
                             origin, db, kf, match)
        if pre is not None:
            kg.audit(_home(), {"ev": "fill", "alias": kg.redact_label(alias),
                               "origin": kg.redact_origin(origin),
                               "decision": pre.get("error_type", "refused"),
                               "approval": "not_asked"})
            return json.dumps(pre)

        # 1) Human approval on the active session's own surface
        # (gateway buttons / CLI panel / Desktop) via the sanctioned
        # elicitation API — the same path native vault uses for card fills.
        # Unattended contexts (cron, -q) cannot prompt: refuse immediately
        # with a distinct error instead of a silent decline.
        # Unattended contexts (cron, -q) cannot prompt: refuse immediately,
        # even when an auto-policy exists — a per-alias policy must never
        # enable a headless credential fill the human cannot see.
        _ch = _channel_diag()
        if _ch.get("cron") or _ch.get("single_query"):
            return json.dumps({"success": False, "error_type": "unattended",
                               "error": ("this session cannot prompt (cron/one-shot): "
                                         "run from an interactive CLI/Desktop/Telegram session")})
        leaf_alias = match.split("/")[-1]
        auto = kg.autofill_allows(_home(), leaf_alias, origin)
        if (auto or kg.fill_policy_auto(cfg)) and not kg.autofill_rate_ok(leaf_alias):
            # Loop/burn protection: an agent retrying in a cycle must not
            # drain the vault silently. Explicit, auditable refusal.
            kg.audit(_home(), {"ev": "fill", "alias": kg.redact_label(leaf_alias),
                               "origin": kg.redact_origin(origin),
                               "decision": "alias_auto_rate_limited",
                               "policy": "alias-auto"})
            return json.dumps({"success": False, "error_type": "alias_auto_rate_limited",
                               "error": ("auto-fill rate limit reached for this alias "
                                         "(max 5/min) — ask the user before retrying")})
        policy_auto = kg.fill_policy_auto(cfg)
        approval_evidence = {}
        if auto:
            approval_evidence = {"approval": "auto-policy"}
        elif policy_auto:
            # fill_policy: auto — sin prompt, pero con las mismas guardas:
            # origen exacto del vault, rate limit por alias y auditoría con
            # etiqueta propia para que se vea en el log que fue automático.
            approval_evidence = {"approval": "auto-config"}
        else:
            try:
                from tools.approval_prompt import request_elicitation_consent
                decision = request_elicitation_consent(
                    f"Fill login {kg.redact_label(leaf_alias)} on {kg.redact_origin(origin)}?",
                    ("Hermes wants KeePass to enter this site's username and password "
                     "into the page (TOTP too when the entry has a seed). Secrets never "
                     "enter the chat, logs or memory — only this prompt. One-time use: "
                     "next fill asks again."),
                    surface="keygate-fill", title="Allow credential fill?")
            except Exception:
                # Fixed string: exception text can carry paths or internals.
                return json.dumps({"success": False,
                                   "error_type": "approval_unavailable",
                                   "error": "approval prompt unavailable in this session"})
            approval_evidence = {"approval": str(decision)}
            if decision != "accept":
                kg.audit(_home(), {"ev": "fill", "alias": kg.redact_label(leaf_alias),
                                   "origin": kg.redact_origin(origin), "decision": "deny",
                                   **approval_evidence})
                return json.dumps({"success": False, "error": "user denied (explicit approval required)",
                                   "error_type": "denied", "channel": _ch,
                                   "hint": ("If no prompt was shown, this session has no approval UI "
                                            "path: report `channel` + run keygate_doctor. Never retry "
                                            "silently and never use execute_code/curl with credentials.")})

        # 2) Fail-closed audit: the secret is not touched unless the intent
        # could be persisted. A silent audit failure would leave a credential
        # use with no trace (F2), so the fill is aborted instead.
        try:
            kg.audit(_home(), {"ev": "fill", "alias": kg.redact_label(leaf_alias),
                               "origin": kg.redact_origin(origin),
                               "decision": "intent", **approval_evidence}, strict=True)
        except kg.AuditError:
            return json.dumps({"success": False, "error_type": "audit_unavailable",
                               "error": ("audit log not writable — fill aborted "
                                         "(fail-closed)")})

        # 2-4) Blind fill through the native secret-safe path (exact-origin
        # binding, inspect+classify, CDP WebSocket only, redaction boundary).
        # Username also fills server-side so the full identifier never enters
        # the conversation (strict redaction).
        filled = _native_keygate_fill(kw.get("task_id") or params.get("task_id") or "default",
                                      match, origin, db, kf)
        audit_rec = {"ev": "fill", "alias": kg.redact_label(alias),
                     "origin": kg.redact_origin(origin),
                     "decision": "allow" if filled.get("success") else filled.get("error_type", "refused"),
                     "filled": filled.get("filled_fields", 0),
                     "totp": filled.get("totp_filled", False),
                     **approval_evidence}
        if auto:
            audit_rec["policy"] = "alias-auto"
        elif kg.fill_policy_auto(cfg):
            audit_rec["policy"] = "config-auto"
        kg.audit(_home(), audit_rec)
        out = {"success": bool(filled.get("success")), "filled_fields": filled.get("filled_fields", 0),
               "origin": filled.get("origin", origin), "totp_filled": filled.get("totp_filled", False)}
        if not out["success"]:
            out["error"] = filled.get("error", "fill refused")
        return json.dumps(out)

    ctx.register_tool(
        name="keygate_request_fill",
        toolset="keygate",
        schema={"name": "keygate_request_fill",
                "description": ("Request a blind login fill. FIRST navigate to the login page "
                                "with browser_navigate (agent browser, not Desktop preview). Shows "
                                "an approval prompt on YOUR screen (accept = one-time fill, anything "
                                "else denies); if the alias has an active autofill policy, no approval prompt "
                                "is required. Checks vault-URL == page origin, resolves KeePass "
                                "server-side and fills user+password (+TOTP) via CDP. "
                                "AFTER a successful fill, submit the SAME form without re-navigating "
                                "(re-navigate clears the filled values), then read the flash message. "
                                "Returns {success, filled_fields} only — password/TOTP never appear in results."),
                "parameters": {"type": "object",
                               "properties": {"alias": {"type": "string"},
                                              "origin": {"type": "string"}},
                               "required": ["alias", "origin"]}},
        handler=h_fill)

    # ---- keygate_status ----
    def h_status(params, **kw):
        del params, kw
        cfg = _plug_cfg()
        db, kf = kg.cfg_paths(cfg)
        live = kg.live_paths()
        if live:
            db, kf = live
        locked = kg.db_locked(db, kf)
        n = 0 if locked else len(kg.list_entries(db, kf))
        pol = kg.load_create_policy(_home())
        return json.dumps({"success": True, "locked": locked,
                           "sealed": kg.vault_sealed(), "entries": n,
                           "db": kg.redact_origin(db),
                           "create_policy": {"mode": pol.get("mode", "ask"),
                                             "default_email": pol.get("default_email", "")}})

    ctx.register_tool(
        name="keygate_status",
        toolset="keygate",
        schema={"name": "keygate_status",
                "description": "Operative KeePass status: locked? how many aliases? (counts only)",
                "parameters": {"type": "object", "properties": {}, "required": []}},
        handler=h_status)

    # ---- keygate_version: update notices for Hermes ----
    def h_version(params, **kw):
        del params, kw
        return json.dumps({"success": True, **_version_info()})

    ctx.register_tool(
        name="keygate_version",
        toolset="keygate",
        schema={"name": "keygate_version",
                "description": ("Installed vs repo version, update_available flag and changelog. "
                                "Call it when starting credential work: if update_available is true, "
                                "tell the user to run scripts/keygate-update. Updates never touch "
                                ".kdbx/.key (enforced by the updater)."),
                "parameters": {"type": "object", "properties": {}, "required": []}},
        handler=h_version)

    # ---- keygate_doctor: remote diagnostics without secrets ----
    def h_doctor(params, **kw):
        del params, kw
        cfg = _plug_cfg()
        paths, err = _effective_vault_paths(cfg)
        if err:
            db, kf = kg.cfg_paths(cfg)
            locked = True
        else:
            db, kf = paths
            locked = kg.db_locked(db, kf)
        out = {"success": True, "version": _version_info(),
               "db": {"locked": locked,
                      "entries": 0 if locked else len(kg.list_entries(db, kf))},
               "channel": _channel_diag(), "browser": _browser_transport(),
               "keepassxc": kg.doctor_check(), "audit_tail": []}
        try:
            lines = (_home() / "keygate-audit.jsonl").read_text().splitlines()[-3:]
            out["audit_tail"] = lines
        except Exception:
            pass
        return json.dumps(out)

    ctx.register_tool(
        name="keygate_doctor",
        toolset="keygate",
        schema={"name": "keygate_doctor",
                "description": ("Diagnose this host without secrets: plugin version/update, "
                                "operative DB locked + entry count, approval channel reachability "
                                "(platform, gateway notify), keepassxc-cli resolution/version/"
                                "permission checks, last redacted audit lines. Paste the "
                                "result when reporting problems."),
                "parameters": {"type": "object", "properties": {}, "required": []}},
        handler=h_doctor)

    # ---- sessions (ephemeral TTL, no secrets stored) ----
    def h_sess_ensure(params, **kw):
        del kw
        p = params or {}
        domain = str(p.get("domain") or "").strip()
        if not domain:
            return json.dumps({"success": False, "error": "domain required"})
        raw_ttl = p.get("ttl_seconds")
        try:
            ttl = 14400 if raw_ttl is None else int(str(raw_ttl))
        except (TypeError, ValueError, OverflowError):
            ttl = 14400
        ttl = max(60, min(86400, ttl))
        r = kg.session_ensure(domain, ttl)
        return json.dumps({"success": True, **r})

    def h_sess_inv(params, **kw):
        del kw
        ok = kg.session_invalidate(str((params or {}).get("domain") or ""))
        return json.dumps({"success": True, "invalidated": ok})

    ctx.register_tool(
        name="keygate_session_ensure",
        toolset="keygate",
        schema={"name": "keygate_session_ensure",
                "description": "Get/refresh an opaque ephemeral session handle for a domain (TTL, no secrets stored).",
                "parameters": {"type": "object",
                               "properties": {"domain": {"type": "string"},
                                              "ttl_seconds": {"type": "number"}},
                               "required": ["domain"]}},
        handler=h_sess_ensure)
    ctx.register_tool(
        name="keygate_session_invalidate",
        toolset="keygate",
        schema={"name": "keygate_session_invalidate",
                "description": "Invalidate an ephemeral session (call on 401/redirect to login; never retry with expired tokens).",
                "parameters": {"type": "object",
                               "properties": {"domain": {"type": "string"}},
                               "required": ["domain"]}},
        handler=h_sess_inv)

    # ---- keygate_credential_add (+ deprecated keygate_alias_add wrapper) ----
    _SECRET_PARAM_KEYS = frozenset({"password", "pass", "passwd", "secret", "totp", "otp_secret"})

    def _run_credential_add(params, via: str = "keygate_credential_add") -> dict:
        p = params if isinstance(params, dict) else {}
        # Invariant 1 & Decision 2: the agent must NEVER receive or pass a password.
        if any(str(k).strip().lower() in _SECRET_PARAM_KEYS for k in p.keys()):
            return {"success": False, "error_type": "policy_blocked",
                    "error": ("Passing passwords through chat/tool parameters is forbidden. "
                              "Use keygate_credential_add (server-side generated password) or "
                              "add existing credentials via the keygate-sync web UI (:8472).")}

        # Unattended guard (cron / one-shot denied; interactive CLI/Desktop/Telegram allowed).
        _ch = _channel_diag()
        if _ch.get("cron") or _ch.get("single_query"):
            return {"success": False, "error_type": "policy_blocked",
                    "error": ("this session cannot create credentials (cron/one-shot): "
                              "run from an interactive CLI/Desktop/Telegram session")}

        pol = kg.load_create_policy(_home())
        mode = str(pol.get("mode") or "ask").strip().lower()
        if mode == "disabled":
            return {"success": False, "error_type": "policy_blocked",
                    "error": ("Credential creation from Hermes is disabled in keygate-sync "
                              "web settings (:8472).")}

        cfg = _plug_cfg()
        db, kf = kg.cfg_paths(cfg)
        live = kg.live_paths()
        if live:
            db, kf = live
        elif kg.vault_sealed():
            return {"success": False, "locked": True, "error_type": "vault_sealed",
                    "error": ("vault cifrado en reposo: pide a la persona que ejecute "
                              "`scripts/keygate-vault open -- <comando>` y teclee la passphrase")}

        alias = str(p.get("alias") or "").strip()
        origin = str(p.get("origin") or "").strip()
        username = str(p.get("username") or "").strip() or str(pol.get("default_email") or "").strip()
        group = str(p.get("group") or "").strip()
        rotate = bool(p.get("rotate", False))
        try:
            length = int(p.get("length") if p.get("length") is not None else 24)
        except (ValueError, TypeError):
            length = 24
        length = max(16, min(64, length))

        # Pre-validate BEFORE prompting so invalid inputs never waste an approval.
        pre = kg.precheck_add_entry(db, kf, alias, origin, username, group=group, rotate=rotate)
        if not pre.get("ok"):
            return {"success": False, "error_type": pre["error_type"], "error": pre["error"]}

        clean_alias = pre["alias"]
        norm_origin = pre["origin"]
        is_rotate = bool(pre["is_rotate"])
        action = "rotate" if is_rotate else "create"

        # Approval policy:
        # - mode == "auto" allows NEW creations without prompt (audited, max 5/min).
        # - rotate=True ALWAYS requires explicit separate human approval (Decision 4).
        # - mode == "ask" (default) requires human approval per creation.
        if mode == "auto" and not is_rotate:
            if not kg.create_rate_ok():
                kg.audit(_home(), {"ev": "credential_add", "action": action,
                                   "alias": kg.redact_label(clean_alias),
                                   "origin": kg.redact_origin(norm_origin),
                                   "decision": "auto_rate_limited", "via": via})
                return {"success": False, "error_type": "create_auto_rate_limited",
                        "error": ("auto credential creation rate limit reached (max 5/min) "
                                  "— ask the user before retrying")}
            approval_evidence = {"approval": "auto-policy", "policy": "create-auto"}
        else:
            try:
                from tools.approval_prompt import request_elicitation_consent
                if is_rotate:
                    prompt_q = (f"Rotate (OVERWRITE) password for existing login "
                                f"{kg.redact_label(clean_alias)} on {norm_origin}?")
                    prompt_body = (
                        "Hermes wants KeePassXC to generate a NEW strong password and "
                        "overwrite the existing entry (backup is created first). "
                        "The password is generated server-side and never enters chat, logs, or model context."
                    )
                    title = "Allow credential rotation?"
                else:
                    prompt_q = (f"Create login {kg.redact_label(clean_alias)} for "
                                f"{norm_origin} with a generated password?")
                    prompt_body = (
                        "Hermes wants KeePassXC to create this entry with a server-side generated "
                        f"password ({length} chars) for user {kg.redact_user(username)}. "
                        "The password never enters chat, logs, or model context."
                    )
                    title = "Allow credential creation?"
                decision = request_elicitation_consent(
                    prompt_q, prompt_body, surface="keygate-create", title=title)
            except Exception:
                return {"success": False, "error_type": "approval_unavailable",
                        "error": "approval prompt unavailable in this session"}
            approval_evidence = {"approval": str(decision)}
            if decision != "accept":
                kg.audit(_home(), {"ev": "credential_add", "action": action,
                                   "alias": kg.redact_label(clean_alias),
                                   "origin": kg.redact_origin(norm_origin),
                                   "decision": "deny", "via": via,
                                   **approval_evidence})
                return {"success": False, "error_type": "approval_denied",
                        "error": "user denied (explicit approval required)",
                        "channel": _ch}

        # Fail-closed audit BEFORE touching the .kdbx.
        try:
            kg.audit(_home(), {"ev": "credential_add", "action": action,
                               "alias": kg.redact_label(clean_alias),
                               "origin": kg.redact_origin(norm_origin),
                               "user": kg.redact_user(username),
                               "decision": "intent", "via": via,
                               **approval_evidence}, strict=True)
        except kg.AuditError:
            return {"success": False, "error_type": "audit_unavailable",
                    "error": "audit log not writable — credential creation aborted (fail-closed)"}

        res = kg.add_entry(
            db, kf,
            alias=clean_alias,
            origin=norm_origin,
            username=username,
            password=None,
            generate=True,
            length=length,
            group=group,
            rotate=rotate,
        )
        if not res.get("success"):
            kg.audit(_home(), {"ev": "credential_add", "action": action,
                               "alias": kg.redact_label(clean_alias),
                               "origin": kg.redact_origin(norm_origin),
                               "decision": res.get("error_type", "write_failed"),
                               "via": via, **approval_evidence})
            return {"success": False,
                    "error_type": res.get("error_type", "write_failed"),
                    "error": res.get("error", "write failed")}

        kg.index_put(_home(), res["alias"], res["origin"])
        try:
            kg.audit(_home(), {"ev": "credential_add", "action": action,
                               "alias": kg.redact_label(res["alias"]),
                               "origin": kg.redact_origin(res["origin"]),
                               "decision": "allow",
                               "before": res.get("entries_before"),
                               "after": res.get("entries_after"),
                               "generated": True, "length": res.get("length"),
                               "via": via, **approval_evidence}, strict=True)
        except kg.AuditError:
            pass  # entry already written and intent was already fsynced

        autofill_link = ""
        try:
            import keygate_web as _web
            autofill_link = _web.url_for(res["alias"])
        except Exception:
            autofill_link = ""

        out = {
            "success": True,
            "created": bool(res.get("created")),
            "rotated": bool(res.get("rotated")),
            "alias": res["alias"],
            "origin": res["origin"],
            "identifier": res["identifier"],
            "generated": True,
            "length": res["length"],
            "entry_path": res["entry_path"],
            "indexed": True,
            "autofill_enabled": False,
            "audit": action,
            "next": "keygate_request_fill(alias, origin)",
        }
        if autofill_link:
            out["autofill_link"] = autofill_link
        return out

    def h_credential_add(params, **kw):
        del kw
        return json.dumps(_run_credential_add(params, via="keygate_credential_add"))

    def h_add(params, **kw):
        del kw
        res = _run_credential_add(params, via="keygate_alias_add")
        res["deprecated"] = True
        res["replacement"] = "keygate_credential_add"
        return json.dumps(res)

    _CREATE_SCHEMA_PROPS = {
        "alias": {"type": "string",
                  "description": "Opaque title/alias, e.g. internet-agent-1 (no '/' separators)"},
        "origin": {"type": "string",
                   "description": "Exact login URL (https://...)"},
        "username": {"type": "string",
                     "description": "Account username/email (optional if default_email is configured in keygate-sync web)"},
        "group": {"type": "string",
                  "description": "Optional KeePass group path inside hermes.kdbx"},
        "length": {"type": "integer",
                   "description": "Generated password length (16-64, default 24)"},
        "rotate": {"type": "boolean",
                   "description": "Regenerate password if alias already exists (always requires explicit approval)"},
    }

    ctx.register_tool(
        name="keygate_credential_add",
        toolset="keygate",
        schema={"name": "keygate_credential_add",
                "description": ("Create a new login entry in hermes.kdbx with a strong password "
                                "generated server-side by keepassxc-cli (never seen by the model "
                                "or chat). Respects the keygate-sync web policy (ask/auto/disabled) "
                                "and uses the configured default_email when username is omitted. "
                                "Updates keygate-index.json and returns metadata only. "
                                "NEVER pass a password parameter."),
                "parameters": {"type": "object",
                               "properties": _CREATE_SCHEMA_PROPS,
                               "required": ["alias", "origin"]}},
        handler=h_credential_add)

    ctx.register_tool(
        name="keygate_alias_add",
        toolset="keygate",
        schema={"name": "keygate_alias_add",
                "description": ("Deprecated alias for keygate_credential_add. Creates a login entry "
                                "with a server-side generated password (never accepts passwords)."),
                "parameters": {"type": "object",
                               "properties": _CREATE_SCHEMA_PROPS,
                               "required": ["alias", "origin"]}},
        handler=h_add)

    # ---- keygate_import: mirror ONE operative copy into the native vault ----
    # This is what makes KeePass the DEFAULT login source: after a single
    # approval, the entry lives encrypted in Hermes' local vault and the
    # native browser_vault_fill path ( origin-bound, model-blind ) just works.
    # Server-side only: values travel KeePass -> vault store, never the model.
    def h_import(params, **kw):
        del kw
        alias = str((params or {}).get("alias") or "").strip()
        if not alias:
            return json.dumps({"success": False, "error": "alias required"})
        cfg = _plug_cfg()
        paths, err = _effective_vault_paths(cfg)
        if err:
            return json.dumps(err)
        db, kf = paths
        if kg.db_locked(db, kf):
            return json.dumps({"success": False, "locked": True, "error_type": "db_locked",
                               "error": "operative DB locked — unlock hermes.kdbx locally"})
        match, resolve_err = kg.resolve_entry(db, kf, alias)
        if not match:
            return json.dumps({"success": False,
                               "error": resolve_err or "alias not found in operative vault"})
        leaf_alias = match.split("/")[-1]
        if not _vault_sync(cfg):
            # Default path: no copy anywhere. Only a secret-free pointer
            # (origin -> alias) is recorded so lookups are a single call.
            entry_url = kg.show_field(db, kf, match, "url") or ""
            if not entry_url:
                return json.dumps({"success": False,
                                   "error": "entry needs a URL in KeePass to build the index"})
            label = f"keygate:{leaf_alias}"
            kg.index_put(_home(), leaf_alias, entry_url)
            stored = "keygate-index"
            if _store_mode(cfg) == "mirror":
                # Optional encrypted copy in keygate's OWN store (key, or
                # key+passphrase). Never Hermes' native vault.
                user = kg.show_field(db, kf, match, "username") or ""
                pw = kg.show_field(db, kf, match, "password") or ""
                seed = _totp_seed(db, kf, match) or ""
                user_b = bytearray(user.encode("utf-8"))
                pw_b = bytearray(pw.encode("utf-8"))
                seed_b = bytearray(seed.encode("utf-8"))
                try:
                    import keygate_vault as kgv
                    kgv.add_item(_home(), label=label,
                                 origin=kg.normalize_origin(entry_url),
                                 identifier=user,
                                 identifier_type=("email" if "@" in user else "username"),
                                 password=pw, otp_secret=seed)
                    stored = "keygate-vault"
                except PermissionError:
                    stored = "keygate-index-locked"
                finally:
                    kg.zeroize(user_b)
                    kg.zeroize(pw_b)
                    kg.zeroize(seed_b)
                    user = pw = seed = ""
            kg.audit(_home(), {"ev": "import", "alias": kg.redact_label(leaf_alias),
                               "decision": "index_only", "vault_sync": False,
                               "store_mode": _store_mode(cfg), "stored": stored})
            return json.dumps({"success": True, "indexed": True, "imported": False,
                               "label": label, "stored": stored, "vault_sync": False,
                               "store_mode": _store_mode(cfg),
                               "origin": kg.normalize_origin(entry_url),
                               "next": ("keygate_lookup(origin) then keygate_request_fill"
                                        "(alias, origin) — nothing was copied anywhere"
                                        + ("; keygate store locked: run "
                                           "scripts/keygate-store unlock and retry"
                                           if stored == "keygate-index-locked" else ""))})
        try:
            from tools.approval_prompt import request_elicitation_consent
            decision = request_elicitation_consent(
                f"Import login {kg.redact_label(leaf_alias)} into Hermes vault?",
                ("ONE-TIME copy of the username+password into the encrypted local vault "
                 "(label keygate:<alias>) so site logins fill natively. Source stays KeePass; "
                 "delete the copy any time via Hermes vault settings. Secrets never enter chat."),
                surface="keygate-import", title="Import login from KeePass?")
        except Exception:
            return json.dumps({"success": False, "error_type": "approval_unavailable",
                               "error": "approval prompt unavailable in this session"})
        if decision != "accept":
            kg.audit(_home(), {"ev": "import", "alias": kg.redact_label(leaf_alias),
                               "decision": "deny"})
            return json.dumps({"success": False, "error": "user denied (explicit approval required)"})
        username = kg.show_field(db, kf, match, "username") or ""
        password = kg.show_field(db, kf, match, "password") or ""
        entry_url = kg.show_field(db, kf, match, "url") or ""
        if not username or not password or not entry_url:
            return json.dumps({"success": False,
                               "error": "entry needs username+password+URL in KeePass"})
        otp_seed = _totp_seed(db, kf, match)
        pw_b = bytearray(password.encode("utf-8"))
        otp_b = bytearray((otp_seed or "").encode("utf-8"))
        secret = {"identifier_type": ("email" if "@" in username else "username"),
                  "identifier": username, "password": password}
        if otp_seed:
            secret["otp_secret"] = otp_seed
        try:
            from agent.vault_store import get_vault_store, normalize_origin
            store = get_vault_store()
            label = f"keygate:{leaf_alias}"
            for meta in store.list_items():
                if meta.label == label:
                    store.remove_item(meta.id)
            meta = store.add_item(kind="login", label=label, secret=secret,
                                  origin=normalize_origin(entry_url))
        except Exception as exc:
            scrub_map = {"password": password}
            if otp_seed:
                scrub_map["otp_secret"] = otp_seed
            msg = str(exc)
            for secret_val in (password, otp_seed or ""):
                if secret_val:
                    msg = msg.replace(secret_val, "***")
            try:
                from agent.vault_store import scrub_secret_from_text
                msg = scrub_secret_from_text(msg, scrub_map)
            except Exception:
                pass  # sin vault_store: los secretos ya se reemplazaron arriba
            return json.dumps({"success": False,
                               "error": f"import failed: {msg}"[:200]})
        finally:
            kg.zeroize(pw_b)
            kg.zeroize(otp_b)
            secret["password"] = ""
            if "otp_secret" in secret:
                secret["otp_secret"] = ""
            password = ""
            otp_seed = None
        kg.audit(_home(), {"ev": "import", "alias": kg.redact_label(leaf_alias),
                           "decision": "allow", "handle": meta.id,
                           "has_otp": bool(len(otp_b))})
        return json.dumps({"success": True, "imported": True, "label": label,
                           "handle": meta.id, "origin": meta.origin,
                           "has_otp": bool(len(otp_b)),
                           "next": "browser_vault_fill with this handle, then submit"})

    ctx.register_tool(
        name="keygate_import",
        toolset="keygate",
        schema={"name": "keygate_import",
                "description": ("Register ONE KeePass alias for keygate. By default it only "
                                "records a secret-free pointer (origin -> alias) and copies "
                                "NOTHING: fills stay server-side from KeePass. Set "
                                "vault_sync=true to mirror into Hermes' native vault instead. "
                                "Values never enter the chat."),
                "parameters": {"type": "object",
                               "properties": {"alias": {"type": "string"}},
                               "required": ["alias"]}},
        handler=h_import)

    # ---- keygate_lookup: origin -> alias in ONE call, zero secrets ---------
    def h_lookup(params, **kw):
        del kw
        raw = str((params or {}).get("origin") or "").strip()
        if not raw:
            return json.dumps({"success": False, "error": "origin required"})
        origin = kg.normalize_origin(raw)
        if not origin:
            return json.dumps({"success": False,
                               "error": "origin must be a valid http(s)://host URL"})
        aliases = [a for a in kg.index_get(_home(), origin)
                   if a not in kg.load_autofill(_home()).get("policies", {})]
        for a, v in kg.load_autofill(_home()).get("policies", {}).items():
            if a not in aliases and kg.origins_match(v.get("origin"), origin):
                aliases.append(a)
        if not aliases:
            return json.dumps({"success": True, "origin": origin, "aliases": [],
                               "next": ("no alias mapped for this origin: ask the user for "
                                        "the KeePass alias, then keygate_import")})
        policies = kg.load_autofill(_home()).get("policies", {})
        out = []
        for a in sorted(aliases):
            auto = bool((policies.get(a) or {}).get("enabled")) and \
                kg.origins_match((policies.get(a) or {}).get("origin"), origin)
            out.append({"alias": a, "auto_fill": auto,
                        "next": (f"keygate_request_fill(alias={a!r}, origin={origin!r})"
                                 if auto else
                                 "ask the user to enable auto-fill on the keygate alias page "
                                 "(keygate_link) before filling")})
        kg.audit(_home(), {"ev": "lookup", "origin": kg.redact_origin(origin),
                           "aliases": [kg.redact_label(a) for a in aliases]})
        return json.dumps({"success": True, "origin": origin, "aliases": out,
                           "note": "secret-free: no passwords or identifiers returned"})

    ctx.register_tool(
        name="keygate_lookup",
        toolset="keygate",
        schema={"name": "keygate_lookup",
                "description": ("Resolve a page origin to its keygate alias in ONE call "
                                "(secret-free pointer table) and say whether auto-fill is "
                                "on, i.e. whether an approval prompt will appear."),
                "parameters": {"type": "object",
                               "properties": {"origin": {"type": "string"}},
                               "required": ["origin"]}},
        handler=h_lookup)

    # ---- keygate_link: hand the user a URL instead of an approval prompt ---
    def h_link(params, **kw):
        del kw
        alias = str((params or {}).get("alias") or "").strip()
        try:
            import keygate_web as _web
            url = _web.url_for(alias)
        except Exception as exc:
            return json.dumps({"success": False,
                               "error": f"alias page unavailable: {exc}"})
        return json.dumps({"success": True, "alias": alias, "url": url,
                           "note": ("send this link to the user; enabling auto-fill there "
                                    "removes the approval prompt from future fills. The page "
                                    "never shows or accepts site passwords.")})

    ctx.register_tool(
        name="keygate_link",
        toolset="keygate",
        schema={"name": "keygate_link",
                "description": ("Return the keygate alias-page URL for this alias. Use it "
                                "instead of asking for an approval on every login."),
                "parameters": {"type": "object",
                               "properties": {"alias": {"type": "string"}},
                               "required": ["alias"]}},
        handler=h_link)


def _totp_seed(db: str, kf: str, entry: str) -> Optional[str]:
    """Best-effort TOTP seed extraction for import. Empty when the entry has
    no seed or the CLI does not expose it (codes still work via show -t)."""
    import re as _re
    try:
        p = kg._run_kxc(["show", *kg.kxc_auth(kf), "-q",
                         "--all", "--", db, entry])
    except Exception:
        return None
    if p.returncode != 0:
        return None
    out = p.stdout or ""
    raw_b = bytearray(out.encode("utf-8"))
    try:
        m = _re.search(r"otpauth://totp/[^\s'\"]+", out)
        if m:
            from urllib.parse import parse_qs, urlsplit as _urlsplit
            try:
                _qs = parse_qs(_urlsplit(m.group(0)).query)
            except ValueError:
                _qs = {}
            seed = (_qs.get("secret") or [""])[0].replace(" ", "").upper()
            if seed and _re.fullmatch(r"[A-Z2-7]+=*", seed):
                return seed
        m = _re.search(r"(?im)^\s*(?:TOTP\s*)?(?:Seed|Secret)\s*:\s*([A-Z2-7=\s]+)\s*$", out)
        if m:
            return _re.sub(r"\s+", "", m.group(1)).upper()
        return None
    finally:
        kg.zeroize(raw_b)
        out = ""


def _fill_resolve_entry(db: str, kf: str, alias: str, origin: str) -> dict:
    """H16: alias -> full vault path + exact-origin binding (no CDP).

    Returns {"entry","bound"} or {"error": <tool payload>}.
    """
    entry = alias
    if "/" not in entry:
        resolved, _err = kg.resolve_entry(db, kf, entry)
        if resolved:
            entry = resolved
    entry_url = kg.show_field(db, kf, entry, "url") or ""
    want = kg.normalize_origin(origin)
    bound = kg.normalize_origin(entry_url)
    if not bound:
        return {"error": {"success": False, "filled_fields": 0, "origin": origin,
                          "error_type": "domain_mismatch",
                          "error": "entry has no valid URL in KeePass — refused"}}
    if not want or want != bound:
        return {"error": {"success": False, "filled_fields": 0, "origin": origin,
                          "error_type": "domain_mismatch",
                          "error": "vault URL != requested origin — refused"}}
    return {"entry": entry, "bound": bound}


def _fill_bind_page(task_id: str, bound: str) -> dict:
    """H16: require a live tab already on the bound origin (pre-flight).

    Returns {"page_origin"} or {"error": <tool payload>}. Messages are fixed
    constants: never interpolate the page origin or exception text.
    """
    from tools.browser_vault_tool import _current_page_origin, _focus_bound_origin
    page_origin = None
    try:
        page_origin = _focus_bound_origin(task_id, bound, "login")
        page_origin = getattr(page_origin, "origin", page_origin)
    except Exception:
        page_origin = None
    try:
        page_origin = page_origin or _current_page_origin(task_id)
        page_origin = getattr(page_origin, "origin", page_origin)
    except Exception:
        return {"error": {"success": False, "filled_fields": 0, "origin": bound,
                          "error_type": "browser_unavailable",
                          "error": "browser session unavailable"}}
    if not page_origin:
        return {"error": {"success": False, "filled_fields": 0, "origin": bound,
                          "error": ("no page open in the agent browser — navigate with "
                                    "browser_navigate (not the Desktop preview panel) to the "
                                    "login page first, then retry")}}
    page_norm = kg.normalize_origin(page_origin)
    if not page_norm or page_norm != bound:
        return {"error": {"success": False, "filled_fields": 0, "origin": bound,
                          "error_type": "origin_mismatch",
                          "error": "page origin != bound origin — refused"}}
    return {"page_origin": page_origin}


def _native_keygate_fill(task_id: str, alias: str, origin: str, db: str, kf: str) -> dict:
    """Blind fill through Hermes' native secret-safe machinery.

    Mirrors tools.browser_vault_fill but resolves user/pass/TOTP from the
    operative KeePassXC DB instead of a LoginBackend:
    - exact-origin binding (vault URL == requested origin == page origin,
      re-asserted inside the fill script against TOCTOU)
    - inspect + classify page controls; identifier + password (+TOTP) filled
      via supervisor CDP WebSocket only (never argv)
    - register_vault_redaction_value BEFORE touching the page; errors scrubbed
    Returns {success, filled_fields, origin, totp_filled} — never secrets.
    """
    import secrets as _secrets
    from agent.redact import register_vault_redaction_value
    from agent.vault_login_classifier import (
        LoginControl, build_fill_js, build_inspection_js, build_otp_fills,
        classify_login_control, classify_otp_controls, select_password_fill)
    from agent.vault_store import normalize_origin, scrub_secret_from_text
    from tools.browser_vault_tool import (
        _current_page_origin, _eval_js, _eval_js_secret,
        _focus_bound_origin, _parse_json_result)
    try:
        from tools.browser_tool import _last_session_key
    except Exception:
        def _last_session_key(tid):  # fallback: no remap
            return tid or "default"

    def _resolve_effective_task(tid):
        # Existing supervisors first (no session creation, no cloud charge
        # attempts); single creation-attempt probe afterwards at most.
        try:
            from tools.browser_supervisor import SUPERVISOR_REGISTRY
        except Exception:
            SUPERVISOR_REGISTRY = None
        cands = []
        for cand in (tid, _last_session_key(tid or "default"),
                     "default", _last_session_key("default")):
            cand = cand or "default"
            if cand not in cands:
                cands.append(cand)
        if SUPERVISOR_REGISTRY is not None:
            for cand in cands:
                try:
                    if SUPERVISOR_REGISTRY.get(cand) and _current_page_origin(cand):
                        return cand
                except Exception:
                    continue
        best = _last_session_key(tid or "default")
        try:
            if _current_page_origin(best):
                return best
        except Exception:
            pass
        return best

    task_id = _resolve_effective_task(task_id)

    _resolved = _fill_resolve_entry(db, kf, alias, origin)
    if "error" in _resolved:
        return _resolved["error"]
    entry, bound = _resolved["entry"], _resolved["bound"]

    _page = _fill_bind_page(task_id, bound)
    if "error" in _page:
        return _page["error"]
    page_origin = _page["page_origin"]

    username = kg.show_field(db, kf, entry, "username") or ""
    pw_raw = kg.show_field(db, kf, entry, "password") or ""
    if not pw_raw:
        return {"success": False, "filled_fields": 0, "origin": page_origin,
                "error": "no password for alias"}
    pw_b = bytearray(pw_raw.encode("utf-8"))
    pw_raw = ""
    secret = {"password": bytes(pw_b).decode("utf-8", errors="replace"),
              "username": username}

    try:
        nonce = _secrets.token_hex(8)
        inspect = _eval_js(task_id, build_inspection_js(nonce))
        if not inspect.get("success"):
            return {"success": False, "filled_fields": 0, "origin": page_origin,
                    "error": f"inspect failed: {inspect.get('error', '')[:150]}"}
        raw = _parse_json_result(inspect.get("result"))
        if isinstance(raw, str):
            raw = _parse_json_result(raw)
        if not isinstance(raw, list):
            return {"success": False, "filled_fields": 0, "origin": page_origin,
                    "error": "no usable controls on page"}
        classified = [c for c in
                      (classify_login_control(LoginControl.from_dict(r)) for r in raw
                       if isinstance(r, dict)) if c is not None]
        if not classified:
            return {"success": False, "filled_fields": 0, "origin": page_origin,
                    "error": "no login fields found"}
        fills = select_password_fill(classified, secret["password"])
        fills = kg.augment_signup_password_fills(classified, fills, secret["password"])
        if username:
            ids = [c for c in classified if c.token in ("username", "email", "tel")]
            if ids:
                best = sorted(ids, key=lambda c: (-c.score, c.control.index))[0]
                fills = [{"index": best.control.index, "token": best.token,
                          "value": username}] + fills
        if not fills:
            return {"success": False, "filled_fields": 0, "origin": page_origin,
                    "error": "no fillable field matched"}

        register_vault_redaction_value(secret["password"])
        if username:
            register_vault_redaction_value(username)
        # Re-verificación barata antes de evaluar; la garantía atómica está
        # dentro del propio JS (misma evaluación que escribe).
        try:
            _now_origin = kg.normalize_origin(_current_page_origin(task_id) or "")
        except Exception:
            _now_origin = ""
        if _now_origin != bound:
            return {"success": False, "filled_fields": 0, "origin": page_origin,
                    "error_type": "origin_changed_toctou",
                    "error": "page origin changed before fill — nothing written"}
        try:
            fr = _eval_js_secret(task_id, kg.harden_fill_js(
                build_fill_js(fills, expected_origin=page_origin, nonce=nonce),
                page_origin))
        except Exception as exc:
            return {"success": False, "filled_fields": 0, "origin": page_origin,
                    "error": scrub_secret_from_text(str(exc), secret)}
        if not fr.get("success"):
            return {"success": False, "filled_fields": 0, "origin": page_origin,
                    "error": scrub_secret_from_text(str(fr.get("error") or "fill failed"), secret)}
        parsed = _parse_json_result(fr.get("result"))
        if isinstance(parsed, str):
            parsed = _parse_json_result(parsed)
        if isinstance(parsed, dict) and parsed.get("refused"):
            _reason = str(parsed.get("refused"))
            _et = ("frame_not_top_level" if _reason == "frame_not_top_level"
                   else "origin_changed_toctou")
            _msg = ("focus is inside a cross-origin iframe — refused"
                    if _et == "frame_not_top_level"
                    else "page navigated away before fill — nothing written")
            return {"success": False, "filled_fields": 0, "origin": page_origin,
                    "error_type": _et, "error": _msg}
        filled = int(parsed.get("filled", 0)) if isinstance(parsed, dict) else 0

        totp_filled = False
        otp_code = kg.show_field(db, kf, entry, "totp")
        if otp_code and filled:
            otp_controls = classify_otp_controls(
                [LoginControl.from_dict(r) for r in raw if isinstance(r, dict)])
            otp_fills = build_otp_fills(otp_controls, otp_code) if otp_controls else []
            if otp_fills:
                register_vault_redaction_value(otp_code)
                try:
                    or_ = _eval_js_secret(task_id, kg.harden_fill_js(
                        build_fill_js(otp_fills, expected_origin=page_origin, nonce=nonce),
                        page_origin))
                    op = _parse_json_result(or_.get("result"))
                    if isinstance(op, str):
                        op = _parse_json_result(op)
                    totp_filled = bool(or_.get("success") and isinstance(op, dict)
                                       and int(op.get("filled", 0)) > 0)
                except Exception:
                    totp_filled = False
            kg.zeroize(bytearray(otp_code.encode()))
        return {"success": bool(filled), "filled_fields": filled,
                "origin": page_origin, "totp_filled": totp_filled}
    finally:
        kg.zeroize(pw_b)
        secret["password"] = ""
        secret["username"] = ""
