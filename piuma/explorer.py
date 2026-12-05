"""Voce "Scansiona con PiumaAV" nel menu del tasto destro di Esplora risorse.

La voce si registra per l'utente corrente (HKEY_CURRENT_USER\\Software\\Classes),
quindi non servono i permessi di amministratore: su file, cartelle, dischi e
sullo sfondo di una cartella aperta. Su Windows 11 compare in "Mostra altre
opzioni" (o con Maiusc+F10), come per gli altri programmi classici.

Il clic apre una finestra con l'avanzamento e il riepilogo. La scansione gira
con i permessi dell'utente, che non puo' scrivere nella quarantena di PiumaAV:
se trova minacce le segnala e propone di metterle in quarantena chiedendo la
conferma di Windows (UAC) solo in quel momento.

Se si selezionano piu' elementi, Esplora risorse avvia un processo per
ciascuno: i processi si accordano tra loro e una sola finestra li scansiona
tutti.
"""

from __future__ import annotations

import logging
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from . import APP_NAME
from .config import IS_WINDOWS, Config

log = logging.getLogger(__name__)

VERB = "PiumaAV.Scan"
LABEL = "Scansiona con PiumaAV"
# Tipi di oggetto -> segnaposto del percorso che Esplora risorse passa al comando
TARGETS = {
    r"*": "%1",                     # tutti i file
    r"Directory": "%1",             # cartelle
    r"Drive": "%1",                 # dischi e chiavette
    r"Directory\Background": "%V",  # clic destro nel vuoto di una cartella aperta
}
CLASSES = r"Software\Classes"

# Seconda voce: "Segna come sicuro" su file e cartelle
TRUST_VERB = "PiumaAV.Trust"
TRUST_LABEL = "Segna come sicuro (PiumaAV)"
TRUST_TARGETS = {r"*": "%1", r"Directory": "%1"}


# ------------------------------------------------------------- comando e icona
def python_console() -> str:
    """python.exe (con finestra), anche se si gira sotto pythonw.exe."""
    exe = Path(sys.executable)
    if exe.name.lower() == "pythonw.exe":
        cand = exe.with_name("python.exe")
        if cand.exists():
            return str(cand)
    return str(exe)


def launcher() -> list[str]:
    """Programma e argomenti per avviare PiumaAV come e' stato avviato ora."""
    script = os.path.abspath(sys.argv[0]) if sys.argv and sys.argv[0] else ""
    if script.lower().endswith(".py") and os.path.basename(script) != "__main__.py" \
            and os.path.isfile(script):
        return [python_console(), script]            # piuma_run.py dell'installazione Windows
    return [python_console(), "-m", "piuma"]


def build_command(placeholder: str, base: list[str] | None = None, action: str = "explorer-scan") -> str:
    parts = [f'"{p}"' for p in (base or launcher())]
    return " ".join(parts + [action, f'"{placeholder}"'])


def icon_path() -> Path:
    base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
    return Path(base) / "PiumaAV" / "piuma.ico"


def write_icon(dest: Path) -> str | None:
    """Lo scudo verde dell'icona di notifica, salvato come .ico (serve Pillow)."""
    try:
        from .tray import _icon_image
        dest.parent.mkdir(parents=True, exist_ok=True)
        _icon_image().save(dest, format="ICO", sizes=[(16, 16), (32, 32), (48, 48), (64, 64)])
        return str(dest)
    except Exception as exc:  # Pillow assente o cartella non scrivibile: si usa l'icona di Python
        log.debug("icona del menu non creata: %s", exc)
        return None


# ------------------------------------------------------------------ registro
def _winreg():
    import winreg  # solo Windows
    return winreg


def install(base: list[str] | None = None, root=None) -> list[str]:
    """Aggiunge la voce al menu; restituisce le chiavi create."""
    if not IS_WINDOWS:
        raise RuntimeError("Il menu di Esplora risorse esiste solo su Windows.")
    wr = _winreg()
    root = root if root is not None else wr.HKEY_CURRENT_USER
    icon = write_icon(icon_path()) or python_console()
    created = []
    for target, ph in TARGETS.items():
        key = rf"{CLASSES}\{target}\shell\{VERB}"
        with wr.CreateKeyEx(root, key, 0, wr.KEY_WRITE) as k:
            wr.SetValueEx(k, "", 0, wr.REG_SZ, LABEL)
            wr.SetValueEx(k, "MUIVerb", 0, wr.REG_SZ, LABEL)
            wr.SetValueEx(k, "Icon", 0, wr.REG_SZ, icon)
        with wr.CreateKeyEx(root, key + r"\command", 0, wr.KEY_WRITE) as k:
            wr.SetValueEx(k, "", 0, wr.REG_SZ, build_command(ph, base))
        created.append(key)
    for target, ph in TRUST_TARGETS.items():
        key = rf"{CLASSES}\{target}\shell\{TRUST_VERB}"
        with wr.CreateKeyEx(root, key, 0, wr.KEY_WRITE) as k:
            wr.SetValueEx(k, "", 0, wr.REG_SZ, TRUST_LABEL)
            wr.SetValueEx(k, "MUIVerb", 0, wr.REG_SZ, TRUST_LABEL)
            wr.SetValueEx(k, "Icon", 0, wr.REG_SZ, icon)
        with wr.CreateKeyEx(root, key + r"\command", 0, wr.KEY_WRITE) as k:
            wr.SetValueEx(k, "", 0, wr.REG_SZ, build_command(ph, base, "explorer-trust"))
        created.append(key)
    return created


def remove(root=None) -> int:
    """Toglie la voce dal menu; restituisce quante chiavi ha eliminato."""
    if not IS_WINDOWS:
        return 0
    wr = _winreg()
    root = root if root is not None else wr.HKEY_CURRENT_USER
    removed = 0
    keys = [rf"{CLASSES}\{t}\shell\{VERB}" for t in TARGETS]
    keys += [rf"{CLASSES}\{t}\shell\{TRUST_VERB}" for t in TRUST_TARGETS]
    for key in keys:
        for sub in (key + r"\command", key):
            try:
                wr.DeleteKey(root, sub)
                removed += sub == key
            except FileNotFoundError:
                pass
    try:
        icon_path().unlink()
    except OSError:
        pass
    return removed


def installed(root=None) -> bool:
    if not IS_WINDOWS:
        return False
    wr = _winreg()
    root = root if root is not None else wr.HKEY_CURRENT_USER
    try:
        with wr.OpenKey(root, rf"{CLASSES}\*\shell\{VERB}\command"):
            return True
    except OSError:
        return False


# ------------------------------------- piu' elementi selezionati, una finestra
class Batch:
    """Raccoglie i percorsi dei processi avviati insieme da Esplora risorse.

    Ogni processo aggiunge il suo percorso a una coda; chi ottiene il lucchetto
    (rilasciato da Windows anche se il processo muore) attende un attimo e
    scansiona tutto quello che e' in coda. Gli altri escono subito.
    """

    def __init__(self, folder: Path | None = None, wait: float = 0.8):
        self.dir = folder or Path(tempfile.gettempdir()) / "PiumaAV-menu"
        self.queue = self.dir / "coda.txt"
        self.wait = wait
        self._fh = None

    def add(self, paths: list[str]) -> None:
        self.dir.mkdir(parents=True, exist_ok=True)
        data = "".join(p + "\n" for p in paths)
        for _ in range(50):           # su Windows il file puo' essere occupato per un istante
            try:
                with open(self.queue, "a", encoding="utf-8") as fh:
                    fh.write(data)
                return
            except PermissionError:
                time.sleep(0.05)
        raise PermissionError(f"coda non scrivibile: {self.queue}")

    def acquire(self) -> bool:
        self.dir.mkdir(parents=True, exist_ok=True)
        fh = open(self.dir / "finestra.lock", "a+b")
        try:
            if IS_WINDOWS:
                import msvcrt
                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            fh.close()
            return False
        self._fh = fh
        return True

    def release(self) -> None:
        if self._fh is None:
            return
        try:
            if IS_WINDOWS:
                import msvcrt
                self._fh.seek(0)
                msvcrt.locking(self._fh.fileno(), msvcrt.LK_UNLCK, 1)
        except OSError:
            pass
        self._fh.close()       # su Linux chiudere rilascia flock
        self._fh = None

    def pending(self) -> bool:
        try:
            return self.queue.stat().st_size > 0
        except OSError:
            return False

    def take(self) -> list[str]:
        """Svuota la coda e restituisce i percorsi (senza doppioni, in ordine)."""
        tmp = self.dir / f"coda-{os.getpid()}.txt"
        for _ in range(50):
            try:
                os.replace(self.queue, tmp)
                break
            except FileNotFoundError:
                return []
            except PermissionError:
                time.sleep(0.05)
        else:
            return []
        try:
            lines = tmp.read_text(encoding="utf-8").splitlines()
        finally:
            tmp.unlink(missing_ok=True)
        seen, out = set(), []
        for line in lines:
            line = line.strip()
            if line and os.path.normcase(line) not in seen:
                seen.add(os.path.normcase(line))
                out.append(line)
        return out

    def rounds(self):
        """Restituisce i gruppi di percorsi da scansionare (vuoto se ci pensa un'altra finestra)."""
        if not self.acquire():
            return
        try:
            time.sleep(self.wait)        # gli altri processi della stessa selezione si accodano
            while True:
                paths = self.take()
                if paths:
                    yield paths
                if not self.pending():
                    break
        finally:
            self.release()
        # un percorso arrivato proprio ora: se nessun altro lo prende, lo si scansiona
        if self.pending():
            yield from self.rounds()


# ------------------------------------------------------------- la scansione
def is_admin() -> bool:
    if IS_WINDOWS:
        try:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return hasattr(os, "geteuid") and os.geteuid() == 0


def can_quarantine(cfg: Config) -> bool:
    """True se questo processo puo' scrivere nella quarantena."""
    q = cfg.quarantine_dir
    try:
        q.mkdir(parents=True, exist_ok=True)
        probe = q / f".prova-{os.getpid()}"
        probe.write_bytes(b"")
        probe.unlink()
        return True
    except OSError:
        return False


def elevate(args: list[str]) -> bool:
    """Riavvia PiumaAV come amministratore (finestra UAC di Windows)."""
    if not IS_WINDOWS:
        return False
    import ctypes
    exe, *rest = launcher()
    params = subprocess.list2cmdline(rest + args)
    rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, params, None, 1)
    return rc > 32


def _title(text: str) -> None:
    if IS_WINDOWS:
        try:
            import ctypes
            ctypes.windll.kernel32.SetConsoleTitleW(text)
        except Exception:
            pass


def _ask(question: str, default: bool = True) -> bool:
    try:
        answer = input(question).strip().lower()
    except EOFError:
        return False
    if not answer:
        return default
    return answer in ("s", "si", "sì", "y", "yes")


def scan(cfg: Config, paths: list[str], engine=None, out=print) -> list[tuple[str, str, str]]:
    """Scansiona e stampa l'avanzamento; restituisce le minacce trovate."""
    from .scanner import Scanner
    if engine is None:
        from .engine import create_engine
        engine = create_engine(cfg.engine, cfg.data_dir, cfg.reputation)
    scanner = Scanner(cfg, engine)
    tty = sys.stdout is not None and sys.stdout.isatty()
    clr = "\r\033[K" if tty else ""
    count = 0

    def progress(res):
        nonlocal count
        count += 1
        if res.infected:
            out(f"{clr}[!] {res.path}\n    {res.signature}")
        elif tty and count % 25 == 0:
            print(f"{clr}{count} file analizzati... {res.path[-60:]}", end="", flush=True)

    report = scanner.scan_paths(paths, progress)
    out(f"{clr}\n=== Riepilogo ===\nFile analizzati : {report.scanned}\n"
        f"Minacce         : {len(report.threats)}\nNon leggibili   : {report.errors}\n"
        f"Durata          : {report.duration:.1f} s")
    for path, sig, action in report.threats:
        out(f"  - {path}\n    {sig} -> {action}")
    return report.threats


def run_menu_scan(cfg: Config, paths: list[str], pause: bool = True, use_batch: bool = True,
                  batch: Batch | None = None, engine=None) -> int:
    """Punto d'ingresso di "Scansiona con PiumaAV"."""
    # i messaggi tecnici restano nel log; nella finestra solo il necessario
    for h in logging.getLogger().handlers:
        if isinstance(h, logging.StreamHandler) and not isinstance(h, logging.FileHandler):
            h.setLevel(logging.ERROR)
    if use_batch:
        batch = batch or Batch()
        batch.add(paths)
        groups = list(batch.rounds())
    else:
        groups = [paths]
    targets = [p for g in groups for p in g]
    if not targets:
        return 0                             # se ne occupa la finestra gia' aperta
    _title(f"{APP_NAME} - scansione")
    wanted = cfg.action
    direct = can_quarantine(cfg)
    if not direct:
        cfg.action = "report"                # senza permessi si segnala, poi si chiede
    cfg.notifications = False               # il risultato e' gia' nella finestra
    print(f"{APP_NAME}: scansione di")
    for p in targets:
        print("  ", p)
    print()
    threats = scan(cfg, targets, engine=engine)
    code = 1 if threats else 0
    if not threats:
        print("\nNessuna minaccia trovata.")
    elif not direct and wanted != "report":
        print(f"\nPer mettere {'la minaccia' if len(threats) == 1 else 'le minacce'} in quarantena "
              "servono i permessi di amministratore.")
        if _ask("Procedere? Windows chiedera' conferma [S/n] "):
            if elevate(["explorer-scan", "--no-batch", *[t[0] for t in threats]]):
                print("Si apre una nuova finestra con il risultato.")
                pause = False
            else:
                print("Operazione annullata o non riuscita: i file sono rimasti al loro posto.")
    if pause:
        try:
            input("\nPremi Invio per chiudere.")
        except EOFError:
            pass
    return code


# ------------------------------------------------- "Segna come sicuro"
def run_menu_trust(cfg: Config, paths: list[str], pause: bool = True, use_batch: bool = True,
                   confirmed: bool = False, batch: Batch | None = None, ask=None) -> int:
    """Punto d'ingresso di "Segna come sicuro (PiumaAV)".

    Un file viene riconosciuto dal contenuto (resta sicuro se spostato), una
    cartella vale con tutto quello che contiene. Serve la conferma di Windows
    (UAC), perche' l'elenco e' modificabile solo dagli amministratori.
    """
    from . import history
    from . import trusted as tr
    ask = ask or _ask
    for h in logging.getLogger().handlers:
        if isinstance(h, logging.StreamHandler) and not isinstance(h, logging.FileHandler):
            h.setLevel(logging.ERROR)
    if use_batch:
        batch = batch or Batch(Path(tempfile.gettempdir()) / "PiumaAV-sicuri")
        batch.add(paths)
        targets = [p for g in batch.rounds() for p in g]
    else:
        targets = list(paths)
    targets = [p for p in targets if os.path.exists(p)]
    if not targets:
        return 0
    _title(f"{APP_NAME} - segna come sicuro")
    code = 0
    if not confirmed:
        print(f"{APP_NAME}: PiumaAV non blocchera', non mettera' in quarantena e non segnalera' piu':\n")
        for p in targets:
            print(f"  {'[cartella] ' if os.path.isdir(p) else ''}{p}")
            risk = tr.risky_reason(p)
            if risk:
                print(f"    ATTENZIONE: {risk}.")
        print("\nUn file resta sicuro anche se lo sposti; se cambia viene controllato di nuovo.\n"
              "Una cartella vale con tutto quello che contiene, anche i file aggiunti dopo.\n"
              "Fallo solo se sei sicuro che siano affidabili.")
        if not ask("\nSegnare come sicuro? [s/N] ", default=False):
            print("Nessuna modifica.")
            targets = []
    denied = []
    for p in targets:
        try:
            what, added = tr.mark_safe(cfg.data_dir, p)
        except PermissionError:
            denied.append(p)
            continue
        except OSError as exc:
            print(f"  non riuscito: {p} ({exc})")
            code = 1
            continue
        if added:
            history.record(cfg.data_dir, p, "-", "menu di Esplora risorse", f"{what} segnato come sicuro dall'utente")
        print(("  segnato come sicuro: " if added else "  era gia' sicuro: ") + p)
    if denied:
        print("\nServono i permessi di amministratore: Windows chiedera' conferma.")
        if elevate(["explorer-trust", "--no-batch", "--confirmed", *denied]):
            print("Si apre una nuova finestra con il risultato.")
            pause = False
        else:
            print("Operazione annullata o non riuscita: nessuna modifica.")
            code = 1
    if pause:
        try:
            input("\nPremi Invio per chiudere.")
        except EOFError:
            pass
    return code
