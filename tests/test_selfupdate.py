"""Controllo delle nuove versioni di PiumaAV e verifica dell'installer (0.6.6)."""

import hashlib
import io
import json
import time

import pytest

from piuma import __version__, selfupdate as su
from piuma.config import load_config

INSTALLER = b"MZ finto installer di prova" * 100
GOOD = hashlib.sha256(INSTALLER).hexdigest()
BASE = "https://github.com/gbucciante/piuma-av/releases/download/v9.0.0/"


def _cfg(tmp_path, extra=""):
    conf = tmp_path / "config.toml"
    conf.write_text(f'[general]\ndata_dir = "{(tmp_path / "data").as_posix()}"\n{extra}', encoding="utf-8")
    return load_config(conf)


def _release(version="9.0.0", digest=GOOD, with_sidecar=True):
    assets = [{"name": f"PiumaAV-{version}-Windows.zip", "browser_download_url": BASE + "x.zip", "size": 1},
              {"name": f"PiumaAV-{version}-Setup.exe", "browser_download_url": BASE + "Setup.exe",
               "size": len(INSTALLER), "digest": f"sha256:{digest}" if digest else None}]
    if with_sidecar:
        assets.append({"name": f"PiumaAV-{version}-Setup.exe.sha256",
                       "browser_download_url": BASE + "Setup.exe.sha256", "size": 90})
    return {"tag_name": f"v{version}", "html_url": f"https://github.com/gbucciante/piuma-av/releases/tag/v{version}",
            "assets": assets}


class _Resp(io.BytesIO):
    def __init__(self, data, url):
        super().__init__(data)
        self._url = url

    def geturl(self):
        return self._url


@pytest.fixture
def github(monkeypatch):
    """Finto GitHub: url -> bytes. Conta le chiamate all'API."""
    files = {}
    calls = []

    def fake_get(url, timeout=30, accept=""):
        calls.append(url)
        if url not in files:
            raise su.UpdateError(f"404 {url}")
        return _Resp(files[url], url)
    monkeypatch.setattr(su, "_get", fake_get)
    monkeypatch.setattr(su, "check_signature", lambda p: ("Unavailable", ""))

    def publish(release, installer=INSTALLER, sidecar=GOOD):
        files[su.LATEST_API] = json.dumps(release).encode()
        files[BASE + "Setup.exe"] = installer
        files[BASE + "Setup.exe.sha256"] = f"{sidecar}  PiumaAV-Setup.exe\n".encode()
    publish.calls = calls
    return publish


def test_version_compare():
    assert su.is_newer("0.6.10", "0.6.9")
    assert su.is_newer("v1.0", "0.9.9")
    assert su.is_newer("0.7.0", "0.6.5")
    assert not su.is_newer("0.6.5", "0.6.5")
    assert not su.is_newer("0.5.2", "0.6.5")
    assert not su.is_newer("0.6.5-beta", "0.6.5")
    assert not su.is_newer(__version__)


def test_parse_release_finds_installer_and_hashes():
    rel = su.parse_release(_release())
    assert rel.version == "9.0.0" and rel.has_installer
    assert rel.installer_name == "PiumaAV-9.0.0-Setup.exe"
    assert rel.installer_digest == GOOD and rel.sha256_url.endswith(".sha256")


def test_older_release_is_not_offered(tmp_path, github):
    cfg = _cfg(tmp_path)
    github(_release("0.5.2"))
    assert su.check(cfg) is None
    assert su.available(cfg) is None
    assert su.last_check(cfg)


def test_new_release_is_notified_once_and_checked_daily(tmp_path, github):
    cfg = _cfg(tmp_path)
    github(_release())
    rel, tell = su.check_if_due(cfg)
    assert rel.version == "9.0.0" and tell
    n = len(github.calls)
    rel, tell = su.check_if_due(cfg)                     # entro 24 ore: nessuna nuova richiesta
    assert rel.version == "9.0.0" and not tell and len(github.calls) == n
    rel, tell = su.check_if_due(cfg, now=time.time() + su.CHECK_EVERY + 1)
    assert rel.version == "9.0.0" and not tell            # stessa versione: niente seconda notifica
    assert su.available(cfg).version == "9.0.0"


def test_offline_check_waits_before_retrying(tmp_path, github):
    cfg = _cfg(tmp_path)                                  # nessuna release pubblicata: errore
    assert su.check_if_due(cfg) == (None, False)
    n = len(github.calls)
    assert su.check_if_due(cfg) == (None, False)
    assert len(github.calls) == n                         # non martella GitHub ogni minuto
    su.check_if_due(cfg, now=time.time() + su.RETRY_AFTER + 1)
    assert len(github.calls) == n + 1


def test_check_can_be_disabled(tmp_path, github):
    cfg = _cfg(tmp_path, "[update]\ncheck_program = false\n")
    github(_release())
    assert su.check_if_due(cfg) == (None, False)
    assert not github.calls


def test_download_verified(tmp_path, github):
    cfg = _cfg(tmp_path)
    github(_release())
    path, note = su.download_installer(cfg, su.check(cfg))
    assert path.read_bytes() == INSTALLER and "SHA-256" in note


def test_download_with_only_sidecar_hash(tmp_path, github):
    cfg = _cfg(tmp_path)
    github(_release(digest=""))
    path, _ = su.download_installer(cfg, su.check(cfg))
    assert path.exists()


def test_tampered_installer_is_rejected_and_deleted(tmp_path, github):
    cfg = _cfg(tmp_path)
    github(_release(), installer=INSTALLER + b"virus")
    with pytest.raises(su.UpdateError, match="SHA-256"):
        su.download_installer(cfg, su.check(cfg))
    assert not list((tmp_path / "data" / "updates").iterdir())


def test_mismatching_published_hashes_are_rejected(tmp_path, github):
    cfg = _cfg(tmp_path)
    github(_release(), sidecar="0" * 64)
    with pytest.raises(su.UpdateError, match="non coincidono"):
        su.download_installer(cfg, su.check(cfg))


def test_no_published_hash_is_rejected(tmp_path, github):
    cfg = _cfg(tmp_path)
    github(_release(digest="", with_sidecar=False))
    with pytest.raises(su.UpdateError, match="impronta"):
        su.download_installer(cfg, su.check(cfg))


def test_signature_policy(tmp_path, github, monkeypatch):
    cfg = _cfg(tmp_path)
    github(_release())
    rel = su.check(cfg)
    monkeypatch.setattr(su, "check_signature", lambda p: ("HashMismatch", ""))
    with pytest.raises(su.UpdateError, match="firma"):
        su.download_installer(cfg, rel)
    monkeypatch.setattr(su, "check_signature", lambda p: ("NotSigned", ""))
    _, note = su.download_installer(cfg, rel)
    assert "non ancora firmato" in note
    strict = _cfg(tmp_path, "[update]\nrequire_signature = true\n")
    with pytest.raises(su.UpdateError, match="firma"):
        su.download_installer(strict, rel)
    monkeypatch.setattr(su, "check_signature", lambda p: ("Valid", "CN=SignPath Foundation"))
    _, note = su.download_installer(strict, rel)
    assert "SignPath Foundation" in note


def test_only_https():
    with pytest.raises(su.UpdateError, match="HTTPS"):
        su._get("http://example.com/x.exe")


def test_release_without_installer_cannot_be_downloaded(tmp_path):
    rel = su.Release(version="9.0.0")
    with pytest.raises(su.UpdateError, match="pagina"):
        su.download_installer(_cfg(tmp_path), rel)
