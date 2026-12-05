"""File segnati come sicuri dall'utente.

Un file sicuro non viene piu' bloccato, messo in quarantena ne' segnalato da
nessun controllo di PiumaAV (scansioni, tempo reale, programmi aperti,
comportamento, firewall). Si riconosce dall'impronta SHA-256 del contenuto:
resta sicuro anche se viene spostato o rinominato, ma se il file cambia (per
esempio un aggiornamento, o un virus che lo modifica) va segnato di nuovo.

Per una cartella intera con tutto il contenuto si usano invece le esclusioni
per percorso (exclusions.py): vedi `mark_safe`.

L'elenco sta in fidati.json nella cartella dati (sha256 -> percorso), che e'
scrivibile solo dagli amministratori: un programma senza privilegi non puo'
segnarsi da solo come sicuro.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import threading
from pathlib import Path

log = logging.getLogger(__name__)

TRUSTED_FILE = "fidati.json"
_HEX = re.compile(r"^[0-9a-fA-F]{64}$")
_lock = threading.Lock()
# impronte gia' calcolate: (percorso, mtime, dimensione) -> sha256
_hash_cache: dict[tuple[str, int, int], str] = {}
# elenco letto da disco: cartella dati -> (mtime, dimensione, dati)
_list_cache: dict[str, tuple[object, dict[str, str]]] = {}


def trusted_file(data_dir) -> Path:
    return Path(data_dir) / TRUSTED_FILE


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while chunk := fh.read(1 << 16):
            h.update(chunk)
    return h.hexdigest()


def file_hash(path: str) -> str:
    """sha256 del file, ricordato finche' il file non cambia."""
    st = os.stat(path)
    key = (os.path.normcase(os.path.abspath(path)), st.st_mtime_ns, st.st_size)
    with _lock:
        if key in _hash_cache:
            return _hash_cache[key]
    digest = sha256_file(path)
    with _lock:
        if len(_hash_cache) > 5000:
            _hash_cache.clear()
        _hash_cache[key] = digest
    return digest


def trusted(data_dir) -> dict[str, str]:
    """sha256 -> percorso in cui il file e' stato segnato come sicuro."""
    f = trusted_file(data_dir)
    try:
        st = f.stat()
        stamp: object = (st.st_mtime_ns, st.st_size)
    except OSError:
        return {}
    cached = _list_cache.get(str(f))
    if cached and cached[0] == stamp:
        return dict(cached[1])
    try:
        data = json.loads(f.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    data = {k.lower(): str(v) for k, v in data.items() if isinstance(k, str) and _HEX.match(k)} \
        if isinstance(data, dict) else {}
    _list_cache[str(f)] = (stamp, data)
    return dict(data)


def _write(data_dir, data: dict[str, str]) -> None:
    f = trusted_file(data_dir)
    f.parent.mkdir(parents=True, exist_ok=True)
    tmp = f.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, f)


def trust(data_dir, sha256: str, path: str) -> None:
    """Segna come sicuro il contenuto con questa impronta."""
    data = trusted(data_dir)
    data[sha256.lower()] = str(path)
    _write(data_dir, data)
    log.warning("file segnato come sicuro: %s (sha256 %s)", path, sha256.lower())


def trust_file(data_dir, path: str) -> tuple[str, bool]:
    """Segna come sicuro un file esistente. Restituisce (sha256, aggiunto ora)."""
    path = os.path.abspath(os.path.expanduser(path))
    digest = file_hash(path)
    if digest in trusted(data_dir):
        return digest, False
    trust(data_dir, digest, path)
    return digest, True


def untrust(data_dir, key: str) -> list[str]:
    """Toglie dall'elenco un'impronta, o il file indicato (per contenuto o per percorso).
    Restituisce le impronte tolte."""
    data = trusted(data_dir)
    gone: set[str] = set()
    if _HEX.match(key.strip()):
        gone.add(key.strip().lower())
    else:
        norm = os.path.normcase(os.path.abspath(os.path.expanduser(key)))
        gone |= {h for h, p in data.items() if os.path.normcase(os.path.abspath(p)) == norm}
        if os.path.isfile(key):
            try:
                gone.add(file_hash(key))
            except OSError:
                pass
    gone &= data.keys()
    if gone:
        _write(data_dir, {h: p for h, p in data.items() if h not in gone})
        log.info("file non piu' sicuri: %s", ", ".join(sorted(gone)))
    return sorted(gone)


def is_trusted(data_dir, path: str) -> bool:
    """True se il contenuto attuale del file e' stato segnato come sicuro."""
    data = trusted(data_dir)
    if not data or not path:
        return False
    try:
        return file_hash(path) in data
    except OSError:
        return False


# ------------------------------------------------- file o cartella, insieme
def mark_safe(data_dir, path: str) -> tuple[str, bool]:
    """Segna come sicuro un file (per impronta) o una cartella con tutto il contenuto
    (esclusione per percorso). Restituisce ("file"|"cartella", aggiunto ora)."""
    from .exclusions import add_exclusion
    if os.path.isdir(path):
        return "cartella", add_exclusion(data_dir, path)
    if not os.path.isfile(path):
        raise FileNotFoundError(path)
    return "file", trust_file(data_dir, path)[1]


def unmark_safe(data_dir, path: str) -> bool:
    """Toglie un file o una cartella dall'elenco dei sicuri. False se non c'era."""
    from .exclusions import remove_exclusion
    removed = False
    if not os.path.isfile(path):
        removed = remove_exclusion(data_dir, path)
    return bool(untrust(data_dir, path)) or removed


def safe_folders(cfg) -> list[str]:
    """Cartelle (e file) esclusi per percorso: dal menu e dal file di configurazione."""
    from .exclusions import read_exclusions
    return [*read_exclusions(cfg.data_dir), *cfg.exclude]


def read_folders_with_origin(cfg) -> list[str]:
    from .exclusions import read_exclusions
    return [*read_exclusions(cfg.data_dir), *(f"{p}  (dal file di configurazione)" for p in cfg.exclude)]


def in_safe_folder(cfg, path: str) -> bool:
    norm = os.path.normcase(os.path.abspath(path))
    for p in safe_folders(cfg):
        ex = os.path.normcase(os.path.abspath(os.path.expanduser(p)))
        if norm == ex or norm.startswith(ex.rstrip("\\/") + os.sep):
            return True
    return False


def is_safe(cfg, path: str) -> bool:
    """File sicuro per contenuto o dentro una cartella sicura."""
    return bool(path) and (in_safe_folder(cfg, path) or is_trusted(cfg.data_dir, path))


def risky_reason(path: str) -> str | None:
    """Avviso da mostrare prima di segnare come sicuro questo percorso (None se va bene)."""
    if os.path.isdir(path):
        from .exclusions import risky_reason as folder_risk
        return folder_risk(path)
    from .procscan import is_system_file
    if is_system_file(os.path.abspath(path)):
        return ("e' un programma del sistema operativo: PiumaAV smettera' di controllare anche "
                "come viene usato, e i virus lo sfruttano spesso")
    return None
