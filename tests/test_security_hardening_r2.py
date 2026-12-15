"""Regresiones de la revisión de seguridad (ronda 2)."""
import base64
import os
import sys
import threading
import types
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import keygate_lib as kg  # noqa: E402
import keygate_web as kw  # noqa: E402


def test_trash_matches_exact_segments_only():
    assert not kg.is_trash_path("Internet/mullvad-vpn")
    assert kg.validate_alias("mullvad-vpn")[1] is None
    assert kg.is_trash_path("Recycle Bin/old-entry")
    assert kg.is_trash_path("Bóveda/Papelera de reciclaje/viejo")
    assert not kg.is_trash_path("Grupo/trashcan")


def test_normalize_origin_rejects_invalid_dns_labels():
    assert kg.normalize_origin("https://-evil.com") == ""
    assert kg.normalize_origin("https://evil-.com") == ""
    assert kg.normalize_origin("https://bad$host.com") == ""
    assert kg.normalize_origin("https://müller.de/a") == "https://xn--mller-kva.de"


def test_list_entries_keeps_entries_prefix(monkeypatch):
    def fake_run(args):
        return types.SimpleNamespace(
            returncode=0,
            stdout="Entries_backup\nEntries_root\nEntries\n",
        )

    monkeypatch.setattr(kg, "_run_kxc", fake_run)
    entradas = kg.list_entries("db", "kf")
    assert "Entries_backup" in entradas
    assert "Entries_root" in entradas
    assert "Entries" not in entradas


def test_create_rate_ok_has_cap():
    bucket = f"test-bucket-{os.getpid()}-{id(object())}"
    assert all(kg.create_rate_ok(bucket) for _ in range(kg.CREATE_AUTO_MAX))
    assert kg.create_rate_ok(bucket) is False


def test_url_for_percent_encodes_alias(tmp_path, monkeypatch):
    monkeypatch.setenv("HERMES_HOME", str(tmp_path))
    kw.set_password("password-long-enough")
    url = kw.url_for("mi alias&x=1")
    assert "alias=mi%20alias%26x%3D1" in url


def test_save_meta_does_not_leave_tmp_files(tmp_path, monkeypatch):
    monkeypatch.setenv("HERMES_HOME", str(tmp_path))
    kw.set_password("another-long-password")
    sobrantes = list(tmp_path.glob(".keygate-web-*.tmp"))
    assert sobrantes == []


def test_toggle_rejects_cross_site_posts(tmp_path, monkeypatch):
    monkeypatch.setenv("HERMES_HOME", str(tmp_path))
    kg.index_put(tmp_path, "Google", "https://accounts.google.com")
    kw.set_password("password-long-enough")
    srv = ThreadingHTTPServer(("127.0.0.1", 0), kw.Handler)
    hilo = threading.Thread(target=srv.serve_forever, daemon=True)
    hilo.start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    auth = "Basic " + base64.b64encode(b"owner:password-long-enough").decode()

    def post(extra):
        req = urllib.request.Request(
            base + "/toggle", data=b"alias=Google&action=enable", method="POST",
            headers={"Authorization": auth,
                     "Content-Type": "application/x-www-form-urlencoded", **extra})
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status
        except urllib.error.HTTPError as exc:
            return exc.code

    try:
        assert post({"Origin": "https://evil.example"}) == 403
        assert "Google" not in kg.load_autofill(tmp_path)["policies"]
        assert post({"Sec-Fetch-Site": "cross-site"}) == 403
        assert post({"Origin": base, "Sec-Fetch-Site": "same-origin"}) == 200
        assert kg.load_autofill(tmp_path)["policies"]["Google"]["enabled"] is True
    finally:
        srv.shutdown()
        srv.server_close()
