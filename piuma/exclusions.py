"""Esclusioni scelte dal menu dell'icona (o con `piuma exclude`).

Cartelle o file che PiumaAV non deve controllare: valgono per la protezione in
tempo reale, le scansioni pianificate, quelle avviate a mano, il controllo dei
programmi aperti e le chiavette USB.

Si aggiungono a quelle del file di configurazione (`exclude` in [general]) e
sono salvate in exclusions.json nella cartella dati. Quella cartella e'
scrivibile solo dagli amministratori, quindi un programma senza privilegi non
puo' escludersi da solo dai controlli.
"""

from __future__ import annotations

import json
import logging
import os
import subprocess
from pathlib import Path

from .config import IS_MAC, IS_WINDOWS

log = logging.getLogger(__name__)


def exclusions_file(data_dir: Path) -> Path:
    return Path(data_dir) / "exclusions.json"


def _norm(path: str) -> str:
    return os.path.normcase(os.path.abspath(os.path.expanduser(path)))


def read_exclusions(data_dir: Path) -> list[str]:
    """Percorsi esclusi dal menu, nell'ordine in cui sono stati aggiunti."""
    try:
        raw = json.loads(exclusions_file(data_dir).read_text(encoding="utf-8")).get("paths", [])
    except (OSError, ValueError, AttributeError):
        return []
    return [p for p in raw if isinstance(p, str) and p.strip()] if isinstance(raw, list) else []


def _write(data_dir: Path, paths: list[str]) -> None:
    Path(data_dir).mkdir(parents=True, exist_ok=True)
    f = exclusions_file(data_dir)
    tmp = f.with_suffix(".tmp")
    tmp.write_text(json.dumps({"paths": paths}, indent=1, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, f)


def add_exclusion(data_dir: Path, path: str) -> bool:
    """Aggiunge un percorso. False se c'era gia'."""
    path = os.path.abspath(os.path.expanduser(path))
    paths = read_exclusions(data_dir)
    if _norm(path) in {_norm(p) for p in paths}:
        return False
    _write(data_dir, [*paths, path])
    log.warning("esclusione aggiunta: %s", path)
    return True


def remove_exclusion(data_dir: Path, path: str) -> bool:
    """Toglie un percorso. False se non c'era."""
    paths = read_exclusions(data_dir)
    keep = [p for p in paths if _norm(p) != _norm(path)]
    if len(keep) == len(paths):
        return False
    _write(data_dir, keep)
    log.info("esclusione tolta: %s", path)
    return True


def risky_reason(path: str) -> str | None:
    """Motivo per cui escludere questo percorso e' pericoloso (None se va bene)."""
    p = os.path.abspath(path)
    if os.path.dirname(p) == p:
        return "e' un disco intero"
    home = os.path.expanduser("~")
    if _norm(p) == _norm(home):
        return "e' tutta la tua cartella utente"
    for name in ("Downloads", "Desktop", "Scaricati", "Scrivania"):
        if _norm(p) == _norm(os.path.join(home, name)):
            return "e' una delle cartelle dove arrivano piu' spesso i virus"
    if IS_WINDOWS:
        for var in ("SystemRoot", "ProgramFiles", "ProgramFiles(x86)", "TEMP", "APPDATA", "LOCALAPPDATA"):
            v = os.environ.get(var)
            if v and _norm(p) == _norm(v):
                return "e' una cartella di sistema usata spesso dai virus"
    return None


# ------------------------------------------------------------ scelta del file

_PS_PICK_FILE = r"""
Add-Type -AssemblyName System.Windows.Forms
$f = New-Object System.Windows.Forms.OpenFileDialog
$f.Title = 'PiumaAV - scegli il file da non controllare'
$f.Filter = 'Tutti i file (*.*)|*.*'
$owner = New-Object System.Windows.Forms.Form -Property @{TopMost = $true}
if ($f.ShowDialog($owner) -eq 'OK') { [Console]::OutputEncoding = [Text.Encoding]::UTF8; $f.FileName }
"""


def pick_file(title: str = "PiumaAV - scegli il file da non controllare") -> str | None:
    """Finestra di scelta di un file. None se l'utente annulla."""
    try:
        if IS_WINDOWS:
            script = _PS_PICK_FILE.replace("PiumaAV - scegli il file da non controllare", title.replace("'", "''"))
            r = subprocess.run(["powershell", "-NoProfile", "-STA", "-Command", script],
                               capture_output=True, creationflags=0x08000000, timeout=3600)
            path = r.stdout.decode("utf-8", "replace").strip()
        elif IS_MAC:
            r = subprocess.run(["osascript", "-e", f'POSIX path of (choose file with prompt "{title}")'],
                               capture_output=True, text=True, timeout=3600)
            path = r.stdout.strip()
        else:
            import shutil
            if shutil.which("zenity"):
                r = subprocess.run(["zenity", "--file-selection", f"--title={title}"],
                                   capture_output=True, text=True, timeout=3600)
                path = r.stdout.strip()
            else:
                import tkinter
                from tkinter import filedialog
                root = tkinter.Tk()
                root.withdraw()
                try:
                    path = filedialog.askopenfilename(title=title) or ""
                finally:
                    root.destroy()
    except (OSError, subprocess.SubprocessError) as exc:
        log.warning("scelta del file non riuscita: %s", exc)
        return None
    return path if path and os.path.isfile(path) else None
