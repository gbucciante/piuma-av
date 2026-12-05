"""Scansioni avviate a mano dal menu dell'icona: dischi, cartelle, processi.

Tutte le varianti di `piuma scan` (rapida, disco, cartella, solo segnalazione,
processi, processi + memoria) girano in sottofondo, una alla volta, e alla fine
mandano una notifica con il riepilogo.
"""

from __future__ import annotations

import copy
import dataclasses
import glob
import logging
import os
import string
import subprocess
import threading
import time
from typing import Callable

from .config import IS_MAC, IS_WINDOWS, Config
from .notify import notify

log = logging.getLogger(__name__)

# GetDriveTypeW
_DRIVE_TYPES = {2: "chiavetta/disco USB", 3: "disco locale", 4: "disco di rete", 5: "CD/DVD", 6: "disco RAM"}


def list_drives() -> list[tuple[str, str]]:
    """Dischi disponibili come (percorso, descrizione), es. ("C:\\", "C:\\ - disco locale")."""
    if IS_WINDOWS:
        return _windows_drives()
    drives = [("/", "/ - disco di sistema")]
    if IS_MAC:
        mounts = sorted(glob.glob("/Volumes/*"))
    else:
        user = os.environ.get("USER", "")
        mounts = sorted({*glob.glob(f"/media/{user}/*"), *glob.glob(f"/run/media/{user}/*"),
                         *glob.glob("/media/*/*"), *glob.glob("/mnt/*")})
    for m in mounts:
        if os.path.isdir(m) and not os.path.realpath(m) == "/":
            drives.append((m, f"{os.path.basename(m)} ({m})"))
    return drives


def _windows_drives() -> list[tuple[str, str]]:
    import ctypes
    k32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
    k32.SetErrorMode(0x0001 | 0x8000)   # niente finestre "inserire un disco" sui lettori vuoti
    mask = k32.GetLogicalDrives()
    out = []
    for i, letter in enumerate(string.ascii_uppercase):
        if not mask & (1 << i):
            continue
        root = f"{letter}:\\"
        kind = k32.GetDriveTypeW(root)
        if kind not in _DRIVE_TYPES:
            continue
        name = ctypes.create_unicode_buffer(261)
        if k32.GetVolumeInformationW(root, name, 261, None, None, None, None, 0):
            label = name.value
        elif kind in (2, 5):
            continue                       # lettore di schede o CD senza supporto inserito
        else:
            label = ""
        desc = _DRIVE_TYPES[kind] + (f" \"{label}\"" if label else "")
        out.append((root, f"{root}  {desc}"))
    return out


_PS_PICK = r"""
Add-Type -AssemblyName System.Windows.Forms
$f = New-Object System.Windows.Forms.FolderBrowserDialog
$f.Description = 'PiumaAV - scegli la cartella da scansionare'
$f.ShowNewFolderButton = $false
$owner = New-Object System.Windows.Forms.Form -Property @{TopMost = $true}
if ($f.ShowDialog($owner) -eq 'OK') { [Console]::OutputEncoding = [Text.Encoding]::UTF8; $f.SelectedPath }
"""


def pick_folder(title: str = "PiumaAV - scegli la cartella da scansionare") -> str | None:
    """Finestra di scelta della cartella. None se l'utente annulla."""
    try:
        if IS_WINDOWS:
            script = _PS_PICK.replace("PiumaAV - scegli la cartella da scansionare", title.replace("'", "''"))
            r = subprocess.run(["powershell", "-NoProfile", "-STA", "-Command", script],
                               capture_output=True, creationflags=0x08000000, timeout=3600)
            path = r.stdout.decode("utf-8", "replace").strip()
        elif IS_MAC:
            r = subprocess.run(["osascript", "-e", f'POSIX path of (choose folder with prompt "{title}")'],
                               capture_output=True, text=True, timeout=3600)
            path = r.stdout.strip()
        else:
            path = _pick_folder_linux(title)
    except (OSError, subprocess.SubprocessError) as exc:
        log.warning("scelta della cartella non riuscita: %s", exc)
        return None
    return path if path and os.path.isdir(path) else None


def _pick_folder_linux(title: str) -> str:
    import shutil
    if shutil.which("zenity"):
        r = subprocess.run(["zenity", "--file-selection", "--directory",
                            f"--title={title}"],
                           capture_output=True, text=True, timeout=3600)
        return r.stdout.strip()
    import tkinter
    from tkinter import filedialog
    root = tkinter.Tk()
    root.withdraw()
    try:
        return filedialog.askdirectory(title=title) or ""
    finally:
        root.destroy()


def report_only_config(cfg: Config) -> Config:
    """Copia della configurazione che segnala soltanto (non sposta, non elimina, non chiude processi).
    La protezione in tempo reale continua a usare la configurazione originale."""
    c = copy.copy(cfg)
    c.action = "report"
    c.processes = dataclasses.replace(cfg.processes, kill_infected=False)
    return c


def _fmt_duration(sec: float) -> str:
    sec = int(sec)
    if sec < 60:
        return f"{sec} s"
    m, s = divmod(sec, 60)
    if m < 60:
        return f"{m} min {s} s"
    h, m = divmod(m, 60)
    return f"{h} h {m} min"


class ManualScans:
    """Esegue una scansione manuale alla volta, in sottofondo, con notifica finale."""

    def __init__(self, cfg: Config, engine_ref: Callable[[], object],
                 on_change: Callable[[], None] | None = None, notify_fn=notify):
        self.cfg = cfg
        self._engine_ref = engine_ref          # il servizio puo' sostituire il motore (clamd)
        self._on_change = on_change or (lambda: None)
        self._notify = notify_fn
        self._lock = threading.Lock()
        self.stop_event = threading.Event()
        self.current: str | None = None        # descrizione della scansione in corso
        self.progress = 0                      # file analizzati finora
        self.report_only = False               # interruttore "Solo segnalazione" del menu

    @property
    def running(self) -> bool:
        return self.current is not None

    def _scanner(self, report_only: bool):
        from .scanner import Scanner
        cfg = report_only_config(self.cfg) if report_only else self.cfg
        return Scanner(cfg, self._engine_ref())

    def start(self, kind: str, paths: list[str] | None = None, label: str = "",
              wait: bool = False) -> bool:
        """kind: "files" (paths) oppure "processes" / "memory". False se gia' in corso."""
        if not self._lock.acquire(blocking=False):
            self._notify("PiumaAV", f"C'e' gia' una scansione in corso ({self.current}). "
                                    "Attendi la fine o interrompila dal menu.")
            return False
        report_only = self.report_only
        self.current = label or kind
        self.progress = 0
        self.stop_event.clear()
        t = threading.Thread(target=self._run, args=(kind, paths or [], self.current, report_only),
                             name="scansione-manuale", daemon=True)
        t.start()
        if wait:
            t.join()
        return True

    def stop(self) -> None:
        if self.running:
            self.stop_event.set()

    def _run(self, kind: str, paths: list[str], label: str, report_only: bool) -> None:
        extra = " (solo segnalazione)" if report_only else ""
        try:
            self._on_change()
            self._notify("PiumaAV", f"Scansione avviata: {label}{extra}.\n"
                                    "Ti avviso io quando ha finito.")
            scanner = self._scanner(report_only)
            if kind in ("processes", "memory"):
                msg = self._run_processes(scanner, kind == "memory")
            else:
                msg = self._run_files(scanner, paths, label)
            self._notify("PiumaAV: scansione terminata", msg + extra)
        except Exception as exc:  # noqa: BLE001
            log.exception("scansione manuale %s fallita", label)
            self._notify("PiumaAV", f"Scansione non riuscita: {exc}")
        finally:
            self.current = None
            self._lock.release()
            self._on_change()

    def _run_files(self, scanner, paths: list[str], label: str) -> str:
        last = [0.0]

        def progress(_res):
            self.progress += 1
            now = time.monotonic()
            if now - last[0] > 3:
                last[0] = now
                self._on_change()

        rep = scanner.scan_paths(paths, progress, source=f"menu:{label}", stop=self.stop_event)
        head = "Scansione INTERROTTA" if self.stop_event.is_set() else label[:1].upper() + label[1:]
        msg = (f"{head}: {rep.scanned} file analizzati in {_fmt_duration(rep.duration)}.\n")
        if not rep.threats:
            return msg + "Nessuna minaccia trovata."
        first = os.path.basename(rep.threats[0][0])
        return msg + (f"MINACCE TROVATE: {len(rep.threats)} (es. {first}, {rep.threats[0][2]}). "
                      "Dettagli nel log.")

    def _run_processes(self, scanner, memory: bool) -> str:
        from .procscan import scan_processes
        t0 = time.time()
        rep = scan_processes(scanner.cfg, scanner, memory=memory)
        msg = (f"Controllati {rep.processes} programmi aperti ({rep.files} file in uso) "
               f"in {_fmt_duration(time.time() - t0)}.\n")
        n = len(rep.threats) + len(rep.memory)
        if not n:
            return msg + ("Nessuna minaccia, nemmeno in memoria." if memory else "Nessuna minaccia trovata.")
        what = rep.threats[0][0] if rep.threats else rep.memory[0]
        return msg + f"MINACCE TROVATE: {n} (es. {os.path.basename(what)}). Dettagli nel log."

    def status_text(self) -> str:
        if not self.running:
            return ""
        return f"Scansione in corso: {self.current} ({self.progress} file)"
