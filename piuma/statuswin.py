"""Finestra di stato: minacce trovate e quarantena, senza usare il terminale.

Si apre dal menu dell'icona (o con `piuma finestra`) in un processo a parte,
cosi' l'icona e la protezione non ne risentono. Usa tkinter, incluso in Python.

Le funzioni senza interfaccia (righe delle tabelle, ripristino, eliminazione)
stanno qui sopra e sono provate dai test; la finestra vera e' in `run_window`.
"""

from __future__ import annotations

import logging
import os
import re
import subprocess
import sys
from dataclasses import dataclass

from . import __version__, history
from .config import IS_MAC, IS_WINDOWS, Config
from . import trusted as tr
from .quarantine import Quarantine, trust

log = logging.getLogger(__name__)

TABS = ("quarantena", "minacce", "sicuri")
SOURCE_WINDOW = "finestra di stato"


# ------------------------------------------------------------ dati
def format_size(n: int) -> str:
    size = float(n)
    for unit in ("byte", "KB", "MB", "GB"):
        if size < 1024 or unit == "GB":
            return f"{int(size)} {unit}" if unit == "byte" else f"{size:.1f} {unit}".replace(".", ",")
        size /= 1024
    return f"{n} byte"


@dataclass
class QuarantineRow:
    id: str
    when: str
    name: str
    folder: str
    threat: str
    size: str


def quarantine_rows(cfg: Config) -> list[QuarantineRow]:
    """Elementi in quarantena, dal piu' recente."""
    from .service import format_when
    rows = []
    for e in reversed(Quarantine(cfg.quarantine_dir).list()):
        rows.append(QuarantineRow(e.id, format_when(e.quarantined_at), os.path.basename(e.original_path),
                                  os.path.dirname(e.original_path), e.signature, format_size(e.size)))
    return rows


def history_rows(cfg: Config) -> list[tuple[str, str, str, str, str]]:
    """(data, file, minaccia, trovata da, esito), dal piu' recente."""
    from .service import format_when
    return [(format_when(e.when), e.path, e.threat, e.source, re.sub(r" \(id \w+\)", "", e.outcome))
            for e in history.load(cfg.data_dir)]


def restore_item(cfg: Config, qid: str) -> str:
    """Ripristina un file, lo segna come fidato e annota l'azione. Restituisce dove e' finito."""
    q = Quarantine(cfg.quarantine_dir)
    entry = q._get(qid)
    dest = q.restore(qid)
    trust(cfg.data_dir, entry.sha256, dest)
    history.record(cfg.data_dir, dest, entry.signature, SOURCE_WINDOW,
                   "ripristinato dall'utente (non verra' piu' segnalato)")
    return dest


def safe_rows(cfg: Config) -> list[tuple[str, str, str, str]]:
    """(chiave, tipo, nome, dove) dei file e delle cartelle sicuri. La chiave serve a toglierli."""
    from .exclusions import read_exclusions
    rows = [("d:" + p, "Cartella" if os.path.isdir(p) else "Percorso", os.path.basename(p.rstrip("\\/")) or p, p)
            for p in read_exclusions(cfg.data_dir)]
    rows += [("h:" + h, "File", os.path.basename(p), os.path.dirname(p))
             for h, p in tr.trusted(cfg.data_dir).items()]
    return rows


def mark_safe_item(cfg: Config, path: str) -> str:
    """Segna come sicuro un file (o cartella) trovato come minaccia. Restituisce "file" o "cartella"."""
    what, added = tr.mark_safe(cfg.data_dir, path)
    if added:
        history.record(cfg.data_dir, path, "-", SOURCE_WINDOW, f"{what} segnato come sicuro dall'utente")
    return what


def unmark_safe_item(cfg: Config, key: str) -> None:
    from .exclusions import remove_exclusion
    kind, _, value = key.partition(":")
    if kind == "d":
        remove_exclusion(cfg.data_dir, value)
    else:
        tr.untrust(cfg.data_dir, value)


def delete_item(cfg: Config, qid: str) -> None:
    """Elimina definitivamente un file dalla quarantena e annota l'azione."""
    q = Quarantine(cfg.quarantine_dir)
    entry = q._get(qid)
    q.delete(qid)
    history.record(cfg.data_dir, entry.original_path, entry.signature, SOURCE_WINDOW,
                   "eliminato definitivamente dall'utente")


def status_lines(cfg: Config) -> list[tuple[str, str]]:
    from . import pause as pz
    from .service import format_when, is_stale, last_update
    sig = format_when(last_update(cfg)) + (" (vecchie di oltre 2 giorni!)" if is_stale(cfg) else "")
    return [
        ("Protezione", pz.describe(pz.status(cfg.data_dir))),
        ("Firme aggiornate", sig),
        ("Modalita'", cfg.mode),
        ("Versione", __version__),
    ]


def open_path(path) -> None:
    if IS_WINDOWS:
        os.startfile(path)  # type: ignore[attr-defined]
    else:
        subprocess.Popen(["open" if IS_MAC else "xdg-open", str(path)])


def show_in_folder(path: str) -> None:
    """Apre la cartella del file, selezionandolo se possibile."""
    if IS_WINDOWS and os.path.exists(path):
        subprocess.Popen(["explorer", "/select,", os.path.normpath(path)])
    else:
        folder = path if os.path.isdir(path) else os.path.dirname(path)
        if os.path.isdir(folder):
            open_path(folder)


def launch(tab: str = "quarantena") -> subprocess.Popen:
    """Apre la finestra in un processo separato (chiamata dall'icona)."""
    flags = 0x08000000 if IS_WINDOWS else 0      # CREATE_NO_WINDOW: niente console nera
    exe = sys.executable
    if IS_WINDOWS and exe.lower().endswith("python.exe"):
        w = exe[:-len("python.exe")] + "pythonw.exe"
        if os.path.exists(w):
            exe = w
    # PIUMA_CONFIG e PYTHONPATH passano al processo figlio con l'ambiente
    return subprocess.Popen([exe, "-m", "piuma", "finestra", "--scheda", tab], creationflags=flags)


# ------------------------------------------------------------ finestra
def run_window(cfg: Config, tab: str = "quarantena") -> int:
    try:
        import tkinter as tk
        from tkinter import messagebox, ttk
    except ImportError:
        print("La finestra richiede tkinter (incluso nell'installazione standard di Python).", file=sys.stderr)
        return 2

    if IS_WINDOWS:
        try:                                    # testo nitido sugli schermi ad alta risoluzione
            import ctypes
            ctypes.windll.shcore.SetProcessDpiAwareness(1)  # type: ignore[attr-defined]
        except Exception:  # noqa: BLE001
            pass

    root = tk.Tk()
    root.title("PiumaAV - Stato e quarantena")
    root.geometry("980x560")
    root.minsize(720, 400)
    style = ttk.Style(root)
    if IS_WINDOWS and "vista" in style.theme_names():
        style.theme_use("vista")
    style.configure("Head.TLabel", font=("Segoe UI", 13, "bold") if IS_WINDOWS else ("TkDefaultFont", 13, "bold"))
    style.configure("Key.TLabel", foreground="#555555")

    # --- intestazione con lo stato
    head = ttk.Frame(root, padding=(14, 12, 14, 6))
    head.pack(fill="x")
    ttk.Label(head, text="PiumaAV", style="Head.TLabel").grid(row=0, column=0, columnspan=4, sticky="w")
    status_vars: dict[str, tk.StringVar] = {}
    for i, (key, value) in enumerate(status_lines(cfg)):
        ttk.Label(head, text=key + ":", style="Key.TLabel").grid(row=1 + i // 2, column=(i % 2) * 2,
                                                              sticky="w", padx=(0, 6))
        status_vars[key] = tk.StringVar(value=value)
        ttk.Label(head, textvariable=status_vars[key]).grid(row=1 + i // 2, column=(i % 2) * 2 + 1,
                                                            sticky="w", padx=(0, 40))

    book = ttk.Notebook(root, padding=(10, 6, 10, 10))
    book.pack(fill="both", expand=True)

    def make_tree(parent, columns):
        frame = ttk.Frame(parent)
        tree = ttk.Treeview(frame, columns=[c[0] for c in columns], show="headings", selectmode="extended")
        for key, title, width, stretch in columns:
            tree.heading(key, text=title)
            tree.column(key, width=width, stretch=stretch, anchor="w")
        sb = ttk.Scrollbar(frame, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=sb.set)
        tree.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        return frame, tree

    # --- scheda quarantena
    qtab = ttk.Frame(book, padding=8)
    book.add(qtab, text="Quarantena")
    ttk.Label(qtab, wraplength=900, justify="left",
              text="I file qui sotto sono stati resi innocui e messi da parte. Ripristinali solo se sei "
                   "sicuro che siano affidabili (per esempio un programma che conosci segnalato per "
                   "errore).").pack(fill="x", pady=(0, 6))
    qframe, qtree = make_tree(qtab, [("when", "Data", 140, False), ("name", "File", 190, False),
                                     ("threat", "Minaccia", 260, True), ("folder", "Cartella originale", 260, True),
                                     ("size", "Dimensione", 85, False)])
    qframe.pack(fill="both", expand=True)
    qempty = ttk.Label(qtab, text="La quarantena e' vuota: nessun file da gestire.", foreground="#2e7d32")
    qbtns = ttk.Frame(qtab, padding=(0, 8, 0, 0))
    qbtns.pack(fill="x")

    # --- scheda cronologia
    htab = ttk.Frame(book, padding=8)
    book.add(htab, text="Minacce trovate")
    hframe, htree = make_tree(htab, [("when", "Data", 140, False), ("path", "File", 270, True),
                                     ("threat", "Minaccia", 210, True), ("source", "Trovata da", 130, False),
                                     ("outcome", "Esito", 170, True)])
    hframe.pack(fill="both", expand=True)
    hempty = ttk.Label(htab, text="Nessuna minaccia trovata finora (la cronologia parte da questa versione).",
                       foreground="#2e7d32")
    hbtns = ttk.Frame(htab, padding=(0, 8, 0, 0))
    hbtns.pack(fill="x")

    # --- scheda file sicuri
    stab = ttk.Frame(book, padding=8)
    book.add(stab, text="File sicuri")
    ttk.Label(stab, wraplength=900, justify="left",
              text="PiumaAV non blocca, non mette in quarantena e non segnala questi file e cartelle. "
                   "Un file resta sicuro anche se lo sposti, ma se cambia viene controllato di nuovo; "
                   "una cartella vale con tutto quello che contiene.").pack(fill="x", pady=(0, 6))
    sframe, stree = make_tree(stab, [("kind", "Tipo", 90, False), ("name", "Nome", 220, False),
                                     ("where", "Dove", 520, True)])
    sframe.pack(fill="both", expand=True)
    sempty = ttk.Label(stab, text="Nessun file o cartella segnato come sicuro.", foreground="#555555")
    sbtns = ttk.Frame(stab, padding=(0, 8, 0, 0))
    sbtns.pack(fill="x")

    state = {"sig": None}

    def selected_ids() -> list[str]:
        return list(qtree.selection())

    def refresh(force: bool = False):
        hf = history.history_file(cfg.data_dir)
        try:
            qsig = sorted((p.name, p.stat().st_mtime) for p in cfg.quarantine_dir.glob("*.json"))
        except OSError:
            qsig = []
        tf, ef = tr.trusted_file(cfg.data_dir), cfg.data_dir / "exclusions.json"
        sig = (qsig, hf.stat().st_mtime if hf.exists() else 0,
               tf.stat().st_mtime if tf.exists() else 0, ef.stat().st_mtime if ef.exists() else 0)
        for key, value in status_lines(cfg):
            status_vars[key].set(value)
        if not force and sig == state["sig"]:
            return
        state["sig"] = sig
        keep = set(qtree.selection())
        qtree.delete(*qtree.get_children())
        rows = quarantine_rows(cfg)
        for r in rows:
            qtree.insert("", "end", iid=r.id, values=(r.when, r.name, r.threat, r.folder, r.size))
        qtree.selection_set([i for i in keep if qtree.exists(i)])
        book.tab(qtab, text=f"Quarantena ({len(rows)})")
        if rows:
            qempty.pack_forget()
        else:
            qempty.pack(before=qbtns, fill="x", pady=4)
        htree.delete(*htree.get_children())
        hrows = history_rows(cfg)
        for r in hrows:
            htree.insert("", "end", values=r)
        book.tab(htab, text=f"Minacce trovate ({len(hrows)})")
        if hrows:
            hempty.pack_forget()
        else:
            hempty.pack(before=hbtns, fill="x", pady=4)
        stree.delete(*stree.get_children())
        srows = safe_rows(cfg)
        for key, kind, name, where in srows:
            stree.insert("", "end", iid=key, values=(kind, name, where))
        book.tab(stab, text=f"File sicuri ({len(srows)})")
        if srows:
            sempty.pack_forget()
        else:
            sempty.pack(before=sbtns, fill="x", pady=4)
        update_buttons()

    def describe(ids: list[str]) -> str:
        names = [qtree.set(i, "name") for i in ids]
        shown = "\n".join(f"  - {n}" for n in names[:8])
        return shown + (f"\n  ... e altri {len(names) - 8}" if len(names) > 8 else "")

    def do_restore():
        ids = selected_ids()
        if not ids:
            return
        if not messagebox.askyesno(
                "Ripristina", "Vuoi rimettere al loro posto questi file?\n\n" + describe(ids) +
                "\n\nVerranno segnati come sicuri: PiumaAV non li segnalera' piu'. Fallo solo se sei sicuro che siano affidabili: "
                "un file pericoloso ripristinato puo' infettare il PC.", icon="warning", default="no",
                parent=root):
            return
        done, errors = [], []
        for qid in ids:
            try:
                done.append(restore_item(cfg, qid))
            except (OSError, KeyError, ValueError) as exc:
                errors.append(f"{qtree.set(qid, 'name')}: {exc}")
        refresh(force=True)
        if errors:
            messagebox.showerror("Ripristino", "Alcuni file non sono stati ripristinati:\n\n"
                                 + "\n".join(errors), parent=root)
        if done:
            if len(done) == 1 and messagebox.askyesno(
                    "Ripristino", f"File ripristinato in:\n{done[0]}\n\nAprire la cartella?", parent=root):
                show_in_folder(done[0])
            elif len(done) > 1:
                messagebox.showinfo("Ripristino", f"{len(done)} file ripristinati.", parent=root)

    def do_delete(ids=None):
        ids = ids if ids is not None else selected_ids()
        if not ids:
            return
        if not messagebox.askyesno(
                "Elimina", "Eliminare definitivamente questi file?\n\n" + describe(ids) +
                "\n\nNon si potranno piu' recuperare.", icon="warning", default="no", parent=root):
            return
        errors = []
        for qid in ids:
            try:
                delete_item(cfg, qid)
            except (OSError, KeyError) as exc:
                errors.append(f"{qtree.set(qid, 'name')}: {exc}")
        refresh(force=True)
        if errors:
            messagebox.showerror("Elimina", "Alcuni file non sono stati eliminati:\n\n"
                                 + "\n".join(errors), parent=root)

    def do_mark_safe():
        paths = list(dict.fromkeys(htree.set(i, "path") for i in htree.selection()))
        paths = [p for p in paths if os.path.exists(p)]
        if not paths:
            messagebox.showinfo("Segna come sicuro", "Il file non e' piu' al suo posto (e' in quarantena o "
                                "e' stato eliminato). Per un file in quarantena usa 'Ripristina' nella "
                                "scheda Quarantena: verra' segnato come sicuro.", parent=root)
            return
        shown = "\n".join(f"  - {p}" for p in paths[:8])
        risks = [f"{os.path.basename(p)}: {r}" for p in paths if (r := tr.risky_reason(p))]
        warn = ("\n\nATTENZIONE:\n" + "\n".join(risks)) if risks else ""
        if not messagebox.askyesno(
                "Segna come sicuro", "PiumaAV non blocchera' ne' segnalera' piu':\n\n" + shown + warn +
                "\n\nFallo solo se sei sicuro che siano affidabili.", icon="warning", default="no",
                parent=root):
            return
        errors = []
        for p in paths:
            try:
                mark_safe_item(cfg, p)
            except OSError as exc:
                errors.append(f"{os.path.basename(p)}: {exc}")
        refresh(force=True)
        if errors:
            messagebox.showerror("Segna come sicuro", "Non salvato (servono i permessi di amministratore?):\n\n"
                                 + "\n".join(errors), parent=root)

    def do_unmark_safe():
        keys = list(stree.selection())
        if not keys or not messagebox.askyesno(
                "File sicuri", "PiumaAV tornera' a controllare gli elementi scelti. Continuare?", parent=root):
            return
        errors = []
        for key in keys:
            try:
                unmark_safe_item(cfg, key)
            except OSError as exc:
                errors.append(f"{stree.set(key, 'name')}: {exc}")
        refresh(force=True)
        if errors:
            messagebox.showerror("File sicuri", "Non tolto:\n\n" + "\n".join(errors), parent=root)

    def pick_and_mark(folder: bool):
        from tkinter import filedialog
        path = (filedialog.askdirectory(parent=root, title="Cartella da segnare come sicura") if folder
                else filedialog.askopenfilename(parent=root, title="File da segnare come sicuro"))
        if not path:
            return
        path = os.path.normpath(path)
        risk = tr.risky_reason(path)
        what = "questa cartella con tutto il suo contenuto" if folder else "questo file"
        if not messagebox.askyesno("Segna come sicuro", (f"ATTENZIONE: {risk}.\n\n" if risk else "") +
                                   f"Segnare come sicuro {what}?\n{path}\n\nPiumaAV non lo blocchera' "
                                   "ne' segnalera' piu'.", icon="warning", default="no", parent=root):
            return
        try:
            mark_safe_item(cfg, path)
        except OSError as exc:
            messagebox.showerror("Segna come sicuro", f"Non salvato: {exc}", parent=root)
        refresh(force=True)

    def do_clear_history():
        if messagebox.askyesno("Cronologia", "Cancellare la cronologia delle minacce trovate?\n"
                               "I file in quarantena restano dove sono.", default="no", parent=root):
            history.clear(cfg.data_dir)
            refresh(force=True)

    b_restore = ttk.Button(qbtns, text="Ripristina e segna come sicuro", command=do_restore)
    b_delete = ttk.Button(qbtns, text="Elimina definitivamente", command=do_delete)
    b_all = ttk.Button(qbtns, text="Svuota quarantena", command=lambda: do_delete(list(qtree.get_children())))
    b_restore.pack(side="left")
    b_delete.pack(side="left", padx=6)
    b_all.pack(side="left")
    ttk.Button(qbtns, text="Chiudi", command=root.destroy).pack(side="right")
    ttk.Button(qbtns, text="Aggiorna", command=lambda: refresh(force=True)).pack(side="right", padx=6)

    b_hsafe = ttk.Button(hbtns, text="Segna come sicuro", command=do_mark_safe)
    b_hsafe.pack(side="left")
    ttk.Button(hbtns, text="Cancella cronologia", command=do_clear_history).pack(side="left", padx=6)
    ttk.Button(hbtns, text="Apri log", command=lambda: open_path(cfg.log_dir / "piuma.log")).pack(side="left", padx=6)
    ttk.Button(hbtns, text="Chiudi", command=root.destroy).pack(side="right")

    ttk.Button(sbtns, text="Segna un file come sicuro...", command=lambda: pick_and_mark(False)).pack(side="left")
    ttk.Button(sbtns, text="Segna una cartella come sicura...",
               command=lambda: pick_and_mark(True)).pack(side="left", padx=6)
    b_unsafe = ttk.Button(sbtns, text="Non considerare piu' sicuro", command=do_unmark_safe)
    b_unsafe.pack(side="left")
    ttk.Button(sbtns, text="Chiudi", command=root.destroy).pack(side="right")

    def update_buttons(*_):
        b_hsafe.state(["!disabled"] if htree.selection() else ["disabled"])
        b_unsafe.state(["!disabled"] if stree.selection() else ["disabled"])
        has_sel = bool(qtree.selection())
        for b in (b_restore, b_delete):
            b.state(["!disabled"] if has_sel else ["disabled"])
        b_all.state(["!disabled"] if qtree.get_children() else ["disabled"])

    def show_history_file(_event):
        item = htree.focus()
        if item:
            show_in_folder(htree.set(item, "path"))

    qtree.bind("<<TreeviewSelect>>", update_buttons)
    htree.bind("<<TreeviewSelect>>", update_buttons)
    stree.bind("<<TreeviewSelect>>", update_buttons)
    qtree.bind("<Delete>", lambda e: do_delete())
    htree.bind("<Double-1>", show_history_file)
    root.bind("<Escape>", lambda e: root.destroy())

    def tick():
        try:
            refresh()
        except Exception:  # noqa: BLE001 - un errore di lettura non deve chiudere la finestra
            log.exception("aggiornamento della finestra")
        root.after(3000, tick)

    refresh(force=True)
    book.select({"minacce": htab, "sicuri": stab}.get(tab, qtab))
    root.after(3000, tick)
    root.lift()
    root.attributes("-topmost", True)
    root.after(300, lambda: root.attributes("-topmost", False))
    root.focus_force()
    root.mainloop()
    return 0
