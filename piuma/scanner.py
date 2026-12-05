"""Logica comune di scansione: esclusioni, gestione delle minacce, statistiche."""

from __future__ import annotations

import logging
import os
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from . import history
from .config import Config
from .engine import BaseEngine, ScanResult
from .notify import notify
from .quarantine import Quarantine, delete_file
from .trusted import is_trusted

log = logging.getLogger(__name__)


@dataclass
class ScanReport:
    started: float = field(default_factory=time.time)
    finished: float = 0.0
    scanned: int = 0
    skipped: int = 0
    errors: int = 0
    threats: list[tuple[str, str, str]] = field(default_factory=list)   # (path, firma, azione)

    @property
    def duration(self) -> float:
        return (self.finished or time.time()) - self.started


class Scanner:
    def __init__(self, cfg: Config, engine: BaseEngine):
        self.cfg = cfg
        self.engine = engine
        self.quarantine = Quarantine(cfg.quarantine_dir)
        self._lock = threading.Lock()
        # Non si scansionano mai le cartelle del programma stesso (quarantena, log).
        self._excluded = [os.path.normcase(os.path.abspath(p)) for p in
                          [*cfg.exclude, str(cfg.data_dir)]]
        self._user_excluded: list[str] = []    # scelte dal menu (exclusions.json), rilette se cambiano
        self._user_stamp: object = None
        self._user_checked = 0.0
        self.max_bytes = cfg.engine.max_file_size_mb * 1024 * 1024

    # ------------------------------------------------------------ esclusioni
    def _menu_exclusions(self) -> list[str]:
        """Esclusioni scelte dal menu: il file si ricontrolla al massimo ogni 2 secondi,
        cosi' una modifica dal menu vale subito anche per la protezione gia' avviata."""
        now = time.monotonic()
        if now - self._user_checked < 2.0 and self._user_stamp is not None:
            return self._user_excluded
        self._user_checked = now
        from .exclusions import exclusions_file, read_exclusions
        try:
            st = exclusions_file(self.cfg.data_dir).stat()
            stamp = (st.st_mtime_ns, st.st_size)
        except OSError:
            stamp = 0
        if stamp != self._user_stamp:
            self._user_stamp = stamp
            self._user_excluded = [os.path.normcase(os.path.abspath(p))
                                   for p in read_exclusions(self.cfg.data_dir)] if stamp else []
        return self._user_excluded

    def is_excluded(self, path: str) -> bool:
        norm = os.path.normcase(os.path.abspath(path))
        for ex in (*self._excluded, *self._menu_exclusions()):
            if norm == ex or norm.startswith(ex.rstrip("\\/") + os.sep):
                return True
        return norm.endswith(tuple(self.cfg.exclude_extensions))

    def _too_big(self, path: str) -> bool:
        try:
            return os.path.getsize(path) > self.max_bytes
        except OSError:
            return True

    def _skip(self, path: str) -> bool:
        return self.is_excluded(path) or (os.path.isfile(path) and self._too_big(path))

    # ------------------------------------------------------------ scansione
    def scan_file(self, path: str, source: str = "manuale") -> ScanResult | None:
        if self._skip(path) or not os.path.isfile(path):
            return None
        result = self.engine.scan_file(path)
        self.handle(result, source)
        return result

    def scan_paths(self, paths: list[str], progress: Callable[[ScanResult], None] | None = None,
                   source: str = "manuale", stop: threading.Event | None = None) -> ScanReport:
        report = ScanReport()
        for root in paths:
            if not os.path.exists(root):
                log.warning("percorso inesistente: %s", root)
                continue
            for result in self.engine.scan_tree(root, self._skip):
                report.scanned += 1
                if result.error:
                    report.errors += 1
                    log.debug("errore su %s: %s", result.path, result.error)
                action = self.handle(result, source)
                if action:
                    report.threats.append((result.path, result.signature or "?", action))
                if progress:
                    progress(result)
                if stop is not None and stop.is_set():
                    break
        report.finished = time.time()
        log.info("scansione %s terminata: %d file, %d minacce, %d errori in %.1fs",
                 source, report.scanned, len(report.threats), report.errors, report.duration)
        return report

    # ------------------------------------------------------- gestione minacce
    def handle(self, result: ScanResult, source: str) -> str | None:
        if not result.infected:
            return None
        sig = result.signature or "sconosciuta"
        if is_trusted(self.cfg.data_dir, result.path):
            log.info("file segnato come sicuro dall'utente, ignorato: %s (%s)", result.path, sig)
            result.infected = False      # chi stampa i risultati non deve mostrarlo come minaccia
            result.signature = None
            return None
        action = self.cfg.action
        if sig.startswith("YARA:") and not self.cfg.engine.yara_quarantine and action != "report":
            action = "report"        # regole euristiche: si avvisa, non si sposta
        from .heuristic import heur_score
        score = heur_score(sig)
        if score is not None and score < self.cfg.engine.heuristic_quarantine_score and action != "report":
            action = "report"        # PiumaHeur: sotto la soglia alta si avvisa soltanto
        qid = ""
        with self._lock:
            try:
                if action == "quarantine":
                    entry = self.quarantine.add(result.path, sig)
                    qid = entry.id
                    done = f"messo in quarantena (id {entry.id})"
                elif action == "delete":
                    delete_file(result.path)
                    done = "eliminato"
                else:
                    done = "solo segnalato"
            except OSError as exc:
                done = f"azione fallita: {exc}"
        log.warning("MINACCIA [%s] %s -> %s (%s)", source, result.path, sig, done)
        history.record(self.cfg.data_dir, result.path, sig, source, done, qid)
        if self.cfg.notifications:
            notify("PiumaAV: minaccia rilevata", f"{Path(result.path).name}\n{sig}\n{done}")
        return done
