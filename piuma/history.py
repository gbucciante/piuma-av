"""Cronologia delle minacce trovate, mostrata nella finestra di stato.

Ogni evento e' una riga JSON in data_dir/history.jsonl: quando, quale file,
quale minaccia, chi l'ha trovata (tempo reale, scansione, ...) e cosa e' stato
fatto. Il file viene accorciato quando supera MAX_ENTRIES righe.
"""

from __future__ import annotations

import json
import logging
import threading
import time
from dataclasses import asdict, dataclass
from pathlib import Path

log = logging.getLogger(__name__)

MAX_ENTRIES = 1000
FILE_NAME = "history.jsonl"
_lock = threading.Lock()


@dataclass
class Event:
    when: float
    path: str
    threat: str
    source: str
    outcome: str
    quarantine_id: str = ""


def history_file(data_dir) -> Path:
    return Path(data_dir) / FILE_NAME


def record(data_dir, path: str, threat: str, source: str, outcome: str,
           quarantine_id: str = "", when: float | None = None) -> None:
    """Aggiunge un evento. Non solleva mai: la cronologia non deve fermare la protezione."""
    ev = Event(when if when is not None else time.time(), str(path), threat, source, outcome, quarantine_id)
    f = history_file(data_dir)
    try:
        with _lock:
            f.parent.mkdir(parents=True, exist_ok=True)
            with open(f, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(asdict(ev), ensure_ascii=False) + "\n")
            _trim(f)
    except OSError as exc:
        log.debug("cronologia non scrivibile (%s): %s", f, exc)


def _trim(f: Path) -> None:
    lines = f.read_text(encoding="utf-8").splitlines()
    if len(lines) > MAX_ENTRIES:
        f.write_text("\n".join(lines[-MAX_ENTRIES:]) + "\n", encoding="utf-8")


def load(data_dir) -> list[Event]:
    """Eventi dal piu' recente al piu' vecchio. Righe rovinate vengono saltate."""
    f = history_file(data_dir)
    try:
        lines = f.read_text(encoding="utf-8").splitlines()
    except OSError:
        return []
    out = []
    for line in lines:
        try:
            out.append(Event(**json.loads(line)))
        except (ValueError, TypeError):
            continue
    out.sort(key=lambda e: e.when, reverse=True)
    return out


def clear(data_dir) -> None:
    with _lock:
        history_file(data_dir).unlink(missing_ok=True)
