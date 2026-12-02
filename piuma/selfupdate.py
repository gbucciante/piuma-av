"""Controllo delle nuove versioni di PiumaAV (il programma, non le firme).

Come funziona:
* una volta al giorno (e a richiesta dal menu o con `piuma version --check`) si legge
  l'ultima release pubblicata su GitHub, solo in HTTPS;
* se e' piu' recente di quella installata si avvisa con una notifica e una voce nel
  menu dell'icona. NON si installa mai nulla da soli: serve un clic dell'utente;
* prima di aprire l'installer scaricato si controlla che:
  1. l'impronta SHA-256 del file coincida con quella che GitHub calcola per ogni file
     di release (campo "digest") e con il file .sha256 pubblicato insieme alla release;
     se una delle due manca vale l'altra, se mancano entrambe il file viene rifiutato;
  2. su Windows, la firma digitale (Authenticode) non sia alterata: una firma non
     valida fa rifiutare il file. Finche' le release non sono firmate (SignPath non
     ancora attivo) un file senza firma e' accettato con un avviso, a meno che nella
     configurazione ci sia `[update] require_signature = true`.
* l'installer parte in primo piano: Windows chiede la conferma dell'amministratore
  e l'utente vede tutti i passaggi.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import subprocess
import time
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass, field
from pathlib import Path

from . import __version__
from .config import IS_WINDOWS, Config

log = logging.getLogger(__name__)

REPO = "gbucciante/piuma-av"
LATEST_API = f"https://api.github.com/repos/{REPO}/releases/latest"
RELEASES_PAGE = f"https://github.com/{REPO}/releases/latest"
CHECK_EVERY = 24 * 3600          # controllo automatico una volta al giorno
RETRY_AFTER = 6 * 3600           # dopo un controllo fallito (es. PC offline) si riprova tra 6 ore
STATE_NAME = "program_release.json"
SHA256_RE = re.compile(r"(?<![0-9a-fA-F])([0-9a-fA-F]{64})(?![0-9a-fA-F])")
MAX_INSTALLER = 200 * 1024 * 1024


class UpdateError(OSError):
    """Il nuovo installer non puo' essere usato (download o verifica falliti)."""


@dataclass
class Release:
    version: str
    page: str = RELEASES_PAGE
    installer_name: str = ""
    installer_url: str = ""
    installer_digest: str = ""       # sha256 calcolato da GitHub ("" se non fornito)
    installer_size: int = 0
    sha256_url: str = ""             # file .sha256 allegato alla release
    checked_at: float = field(default_factory=time.time)

    @property
    def has_installer(self) -> bool:
        return bool(self.installer_url)


# --- versioni ------------------------------------------------------------------------------

def parse_version(text: str) -> tuple[int, ...]:
    """'v0.6.10' -> (0, 6, 10). Le parti non numeriche (es. '-beta') sono ignorate."""
    nums = re.findall(r"\d+", (text or "").split("-")[0].split("+")[0])
    return tuple(int(n) for n in nums[:4]) or (0,)


def is_newer(candidate: str, current: str = __version__) -> bool:
    a, b = parse_version(candidate), parse_version(current)
    width = max(len(a), len(b))
    return a + (0,) * (width - len(a)) > b + (0,) * (width - len(b))


# --- GitHub -------------------------------------------------------------------------------

def _get(url: str, timeout: int = 30, accept: str = "") -> urllib.request.addinfourl:
    if not url.lower().startswith("https://"):
        raise UpdateError(f"rifiutato: solo HTTPS e' ammesso ({url})")
    req = urllib.request.Request(url, headers={"User-Agent": f"PiumaAV/{__version__}"})
    if accept:
        req.add_header("Accept", accept)
    resp = urllib.request.urlopen(req, timeout=timeout)
    if not resp.geturl().lower().startswith("https://"):
        resp.close()
        raise UpdateError("rifiutato: reindirizzamento verso un indirizzo non HTTPS")
    return resp


def parse_release(data: dict) -> Release:
    version = str(data.get("tag_name") or data.get("name") or "").lstrip("vV").strip()
    if not version:
        raise UpdateError("risposta di GitHub senza numero di versione")
    rel = Release(version=version, page=str(data.get("html_url") or RELEASES_PAGE))
    assets = {str(a.get("name", "")): a for a in data.get("assets") or []}
    for name, asset in assets.items():
        if name.lower().endswith("-setup.exe"):
            rel.installer_name = name
            rel.installer_url = str(asset.get("browser_download_url") or "")
            rel.installer_size = int(asset.get("size") or 0)
            digest = str(asset.get("digest") or "")
            if digest.lower().startswith("sha256:"):
                rel.installer_digest = digest.split(":", 1)[1].lower()
            side = assets.get(name + ".sha256")
            if side:
                rel.sha256_url = str(side.get("browser_download_url") or "")
            break
    return rel


def fetch_latest(timeout: int = 30) -> Release:
    try:
        with _get(LATEST_API, timeout, "application/vnd.github+json") as resp:
            data = json.loads(resp.read(2 * 1024 * 1024).decode("utf-8"))
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            raise UpdateError("nessuna versione pubblicata su GitHub") from exc
        raise UpdateError(f"GitHub ha risposto {exc.code}") from exc
    except (urllib.error.URLError, TimeoutError, ValueError) as exc:
        raise UpdateError(f"controllo non riuscito: {exc}") from exc
    return parse_release(data)


# --- stato salvato ------------------------------------------------------------------------

def _state_file(cfg: Config) -> Path:
    return Path(cfg.data_dir) / STATE_NAME


def load_cached(cfg: Config) -> Release | None:
    try:
        data = json.loads(_state_file(cfg).read_text(encoding="utf-8"))
        return Release(**{k: v for k, v in data.items() if k in Release.__dataclass_fields__})
    except (OSError, ValueError, TypeError):
        return None


def _save(cfg: Config, rel: Release, notified: str = "") -> None:
    data = asdict(rel)
    old = _read_raw(cfg)
    data["notified"] = notified or old.get("notified", "")
    try:
        Path(cfg.data_dir).mkdir(parents=True, exist_ok=True)
        _state_file(cfg).write_text(json.dumps(data, indent=2), encoding="utf-8")
    except OSError as exc:
        log.debug("stato delle versioni non salvato: %s", exc)


def _read_raw(cfg: Config) -> dict:
    try:
        return json.loads(_state_file(cfg).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def available(cfg: Config) -> Release | None:
    """Versione piu' recente gia' trovata dall'ultimo controllo (None se si e' aggiornati)."""
    rel = load_cached(cfg)
    return rel if rel and is_newer(rel.version) else None


def last_check(cfg: Config) -> float | None:
    rel = load_cached(cfg)
    return rel.checked_at if rel else None


def check(cfg: Config) -> Release | None:
    """Interroga GitHub, salva il risultato e restituisce la nuova versione (o None)."""
    rel = fetch_latest()
    _save(cfg, rel)
    if is_newer(rel.version):
        log.info("disponibile PiumaAV %s (installata %s)", rel.version, __version__)
        return rel
    log.info("PiumaAV %s e' l'ultima versione", __version__)
    return None


def check_if_due(cfg: Config, now: float | None = None) -> tuple[Release | None, bool]:
    """Controllo automatico giornaliero. Restituisce (nuova versione, va notificata?).
    La notifica si manda una sola volta per ogni nuova versione."""
    if not getattr(cfg.update, "check_program", True):
        return None, False
    now = now or time.time()
    raw = _read_raw(cfg)
    last = last_check(cfg)
    failed = float(raw.get("failed_at") or 0)
    if (last and now - last < CHECK_EVERY) or (failed > (last or 0) and now - failed < RETRY_AFTER):
        return available(cfg), False
    try:
        rel = check(cfg)
    except UpdateError as exc:
        log.info("controllo nuove versioni: %s", exc)
        raw["failed_at"] = now
        try:
            Path(cfg.data_dir).mkdir(parents=True, exist_ok=True)
            _state_file(cfg).write_text(json.dumps(raw, indent=2), encoding="utf-8")
        except OSError:
            pass
        return available(cfg), False
    if rel and _read_raw(cfg).get("notified") != rel.version:
        _save(cfg, rel, notified=rel.version)
        return rel, True
    return rel, False


# --- download e verifica ------------------------------------------------------------------

def sha256_of(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _expected_hashes(rel: Release) -> list[str]:
    hashes = []
    if rel.installer_digest:
        hashes.append(rel.installer_digest.lower())
    if rel.sha256_url:
        try:
            with _get(rel.sha256_url) as resp:
                text = resp.read(4096).decode("utf-8", "replace")
            m = SHA256_RE.search(text)
            if m:
                hashes.append(m.group(1).lower())
        except (OSError, ValueError) as exc:
            log.warning("file .sha256 non scaricato: %s", exc)
    if not hashes:
        raise UpdateError("la release non pubblica l'impronta SHA-256 dell'installer: download rifiutato")
    if len(set(hashes)) > 1:
        raise UpdateError("le impronte SHA-256 pubblicate non coincidono tra loro: download rifiutato")
    return hashes


def check_signature(path: Path) -> tuple[str, str]:
    """Firma Authenticode del file su Windows: (stato, firmatario).
    Stati: Valid, NotSigned, HashMismatch, NotTrusted, ... ('Unavailable' fuori da Windows)."""
    if not IS_WINDOWS:
        return "Unavailable", ""
    ps = ("$s = Get-AuthenticodeSignature -LiteralPath $env:PIUMA_FILE; "
          "Write-Output $s.Status; if ($s.SignerCertificate) { Write-Output $s.SignerCertificate.Subject }")
    try:
        proc = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps],
                              capture_output=True, text=True, timeout=60, errors="replace",
                              env=dict(os.environ, PIUMA_FILE=str(path)), creationflags=0x08000000)
    except (OSError, subprocess.TimeoutExpired) as exc:
        log.warning("firma digitale non verificabile: %s", exc)
        return "Unknown", ""
    lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
    return (lines[0] if lines else "Unknown"), (lines[1] if len(lines) > 1 else "")


def download_installer(cfg: Config, rel: Release, dest_dir: Path | None = None) -> tuple[Path, str]:
    """Scarica e verifica l'installer. Restituisce (percorso, nota sulla firma).
    Solleva UpdateError (e cancella il file) se una verifica fallisce."""
    if not rel.has_installer:
        raise UpdateError("questa versione non ha un installer da scaricare: usa la pagina della release")
    name = os.path.basename(rel.installer_name)
    if not re.fullmatch(r"[A-Za-z0-9._-]+\.exe", name):
        raise UpdateError(f"nome dell'installer non valido: {rel.installer_name!r}")
    expected = _expected_hashes(rel)
    dest_dir = Path(dest_dir or Path(cfg.data_dir) / "updates")
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest = dest_dir / name
    part = dest.with_suffix(".part")
    try:
        with _get(rel.installer_url, timeout=600) as resp, open(part, "wb") as out:
            total = 0
            for chunk in iter(lambda: resp.read(1024 * 1024), b""):
                total += len(chunk)
                if total > MAX_INSTALLER:
                    raise UpdateError("installer troppo grande: download interrotto")
                out.write(chunk)
        got = sha256_of(part)
        if got not in expected:
            raise UpdateError(f"impronta SHA-256 errata ({got[:16]}...): il file e' stato rifiutato")
        status, signer = check_signature(part)
        require = bool(getattr(cfg.update, "require_signature", False))
        if status == "Valid":
            note = f"firma digitale valida ({signer})" if signer else "firma digitale valida"
        elif status == "NotSigned" and not require:
            note = "installer non ancora firmato digitalmente (impronta SHA-256 verificata)"
        elif status == "Unavailable":
            note = "impronta SHA-256 verificata"
        else:
            raise UpdateError(f"firma digitale non valida ({status}): il file e' stato rifiutato")
        os.replace(part, dest)
    except BaseException:
        part.unlink(missing_ok=True)
        raise
    log.info("installer %s scaricato e verificato: %s", name, note)
    return dest, note


def launch_installer(path: Path) -> None:
    """Apre l'installer in primo piano: l'utente vede la richiesta di amministratore e i passaggi."""
    if IS_WINDOWS:
        os.startfile(str(path))  # type: ignore[attr-defined]
    else:
        raise UpdateError("l'installer automatico esiste solo per Windows")


def open_page(url: str = RELEASES_PAGE) -> None:
    import webbrowser
    webbrowser.open(url if url.lower().startswith("https://") else RELEASES_PAGE)
