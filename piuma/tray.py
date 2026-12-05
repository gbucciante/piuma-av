"""Icona nell'area di notifica (facoltativa: richiede `pystray` e `Pillow`)."""

from __future__ import annotations

import logging
import os
import subprocess
import sys
import threading

from .config import IS_MAC, IS_WINDOWS, Config
from . import __version__
from .notify import notify

log = logging.getLogger(__name__)


def _open(path) -> None:
    if IS_WINDOWS:
        os.startfile(path)  # type: ignore[attr-defined]
    else:
        subprocess.Popen(["open" if IS_MAC else "xdg-open", str(path)])


GREEN = (46, 160, 90)
ORANGE = (235, 140, 20)     # firme non aggiornate da piu' di 2 giorni
GREY = (150, 150, 150)      # protezione in pausa


def _icon_image(color=GREEN):
    from PIL import Image, ImageDraw
    img = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    d.polygon([(32, 4), (58, 14), (54, 40), (32, 60), (10, 40), (6, 14)], fill=color)   # scudo
    d.line([(20, 33), (29, 42), (45, 22)], fill="white", width=6)                       # spunta
    return img


def run_tray(cfg: Config) -> int:
    try:
        import pystray
    except ImportError:
        print("Per l'icona servono: pip install pystray Pillow", file=sys.stderr)
        return 2
    from .service import Service, format_when, is_stale, last_update, program_updated
    from .updater import (DEFAULT_INTERVAL, INTERVAL_CHOICES, describe_interval,
                          set_interval, update_signatures)

    svc = Service(cfg)
    icon_ref: list = []
    threading.Thread(target=svc.run, name="service", daemon=True).start()

    def bg(fn):
        return lambda icon, item: threading.Thread(target=fn, daemon=True).start()

    from .manualscan import ManualScans, list_drives, pick_folder

    def scans_changed():
        if icon_ref:
            refresh(icon_ref[0])

    scans = ManualScans(cfg, lambda: svc.engine, on_change=scans_changed)

    def scan_action(kind, paths=None, label=""):
        return lambda icon, item: scans.start(kind, paths, label)

    def scan_folder(icon, item):
        def run():
            path = pick_folder()
            if path:
                scans.start("files", [path], f"cartella {path}")
        threading.Thread(target=run, daemon=True).start()

    def drive_items():
        try:
            drives = list_drives()
        except Exception:  # noqa: BLE001
            log.exception("elenco dischi non disponibile")
            drives = []
        if not drives:
            yield pystray.MenuItem("Nessun disco trovato", None, enabled=False)
        for root, desc in drives:
            yield pystray.MenuItem(desc, scan_action("files", [root], f"disco {root}"))

    def toggle_report_only(icon, item):
        scans.report_only = not scans.report_only
        icon.update_menu()

    not_running = lambda item: not scans.running

    def update_now():
        from .feeds import update_all
        ok = update_signatures(cfg.update, None)
        update_all(cfg)
        svc.engine.reload()
        if ok:
            svc.state.mark("update")
            notify("PiumaAV", f"Firme aggiornate il {format_when(last_update(cfg))}")
            if icon_ref:
                refresh(icon_ref[0])
        else:
            notify("PiumaAV", "Aggiornamento non riuscito (vedi log). Ultimo riuscito: "
                              + format_when(last_update(cfg)))

    from . import selfupdate as su

    def check_program_now():
        try:
            rel = su.check(cfg)
        except su.UpdateError as exc:
            notify("PiumaAV", f"Controllo delle nuove versioni non riuscito: {exc}")
            return
        if rel:
            notify("PiumaAV: nuova versione disponibile",
                   f"E' uscita la versione {rel.version}. Scegli \"Installa PiumaAV {rel.version}\" dal menu.")
        else:
            notify("PiumaAV", f"Hai gia' l'ultima versione ({__version__}).")
        if icon_ref:
            refresh(icon_ref[0])

    def install_new_version():
        rel = su.available(cfg)
        if not rel:
            return
        if not IS_WINDOWS or not rel.has_installer:
            su.open_page(rel.page)          # niente installer allegato: si apre la pagina della release
            return
        notify("PiumaAV", f"Download di PiumaAV {rel.version} e verifica in corso...")
        try:
            path, note = su.download_installer(cfg, rel)
        except Exception as exc:  # noqa: BLE001
            log.warning("installer non usato: %s", exc)
            notify("PiumaAV: aggiornamento annullato", f"{exc}")
            return
        notify("PiumaAV", f"Installer verificato: {note}. Conferma la richiesta di Windows per installare.")
        try:
            su.launch_installer(path)
        except OSError as exc:
            notify("PiumaAV", f"Impossibile avviare l'installer: {exc}")

    def new_version_label(item):
        rel = su.available(cfg)
        return f"Installa PiumaAV {rel.version} (nuova versione)" if rel else ""

    def toggle_mode(icon, item):
        from .mode import set_mode
        new = "completa" if cfg.mode == "leggera" else "leggera"
        set_mode(cfg.data_dir, new)
        notify("PiumaAV", f"Modalita' {new}: riavvio della protezione...")
        svc.shutdown()
        icon.stop()
        # nuova istanza con la nuova modalita'
        subprocess.Popen([sys.executable, "-m", "piuma", "tray"],
                         creationflags=0x08000000 if IS_WINDOWS else 0)

    from . import pause as pz

    def pause_for(label, duration):
        def action(icon, item):
            def run():
                if not pz.confirm(f"Vuoi davvero disattivare la protezione {label}?\n"
                                  "Il PC restera' esposto finche' non si riattiva."):
                    return
                pz.pause(cfg.data_dir, duration)
                notify("PiumaAV", f"Protezione disattivata {label}")
                refresh(icon)
            threading.Thread(target=run, daemon=True).start()
        return action

    def resume_now(icon, item):
        pz.resume(cfg.data_dir)
        notify("PiumaAV", "Protezione riattivata")
        refresh(icon)

    def _title(stato):
        # suggerimento al passaggio del mouse (Windows lo tronca a 127 caratteri)
        extra = f"\n{scans.status_text()}" if scans.running else ""
        old = " (vecchie di oltre 2 giorni)" if is_stale(cfg) else ""
        rel = su.available(cfg)
        new = f"\nNuova versione {rel.version} disponibile" if rel else ""
        return (f"PiumaAV {__version__} - {stato}{new}\n"
                f"Firme aggiornate: {format_when(last_update(cfg))}{old}{extra}")[:127]

    def _color():
        if pz.is_paused(cfg.data_dir):
            return GREY
        return ORANGE if is_stale(cfg) else GREEN

    def interval_action(hours):
        def action(icon, item):
            cfg.update.interval_hours = set_interval(cfg.data_dir, hours)   # il servizio la legge subito
            notify("PiumaAV", f"Aggiornamento automatico delle firme {describe_interval(hours)}")
            icon.update_menu()
        return action

    def interval_label(hours):
        return describe_interval(hours).capitalize() + (" (consigliato)" if hours == DEFAULT_INTERVAL else "")

    def refresh(icon):
        icon.icon = _icon_image(_color())
        icon.title = _title(pz.describe(pz.status(cfg.data_dir)))
        icon.update_menu()

    def watch_pause(icon):
        icon.visible = True
        if cfg.notifications:
            notify("PiumaAV", "Protezione attiva. Se non vedi lo scudo, cercalo sotto la freccia ^ "
                              "vicino all'orologio (icone nascoste).")
        last = None
        drives = None
        while not svc.stop_event.wait(5):      # aggiorna icona: fine pausa, firme vecchie/aggiornate
            rel = su.available(cfg)
            now = (pz.is_paused(cfg.data_dir), is_stale(cfg), rel.version if rel else None)
            if now != last:
                refresh(icon)
                last = now
            try:                               # chiavetta collegata/tolta: rifai l'elenco dei dischi
                cur = list_drives()
            except Exception:  # noqa: BLE001
                cur = drives
            if cur != drives:
                if drives is not None:
                    icon.update_menu()
                drives = cur

    def is_paused_item(item):
        return pz.is_paused(cfg.data_dir)

    window: list = []

    def open_window(tab):
        def action(icon=None, item=None):
            from .statuswin import launch
            if window and window[0].poll() is None:
                notify("PiumaAV", "La finestra di stato e' gia' aperta (controlla la barra delle applicazioni).")
                return
            try:
                window[:] = [launch(tab)]
            except OSError:
                log.exception("finestra di stato non avviata")
                _open(cfg.quarantine_dir)
        return action

    def quit_(icon, item):
        svc.shutdown()
        icon.stop()

    def firewall_items():
        from .netguard import NetGuard
        try:
            blocked = NetGuard(cfg, signature_check=lambda p: None).blocked()
        except Exception:  # noqa: BLE001
            blocked = []
        if not blocked:
            yield pystray.MenuItem("Nessun programma bloccato", None, enabled=False)
            return

        def allow(path):
            def _do(icon, item):
                NetGuard(cfg, signature_check=lambda p: None).allow(path)
                notify("PiumaAV", f"{os.path.basename(path)} ora puo' usare Internet")
            return _do
        for p in blocked[-15:]:
            yield pystray.MenuItem(f"Consenti {os.path.basename(p)}", allow(p))

    from . import exclusions as ex

    from . import history
    from . import trusted as tr

    def safe_pick(kind):
        def action(icon, item):
            def run():
                if kind == "folder":
                    path = pick_folder("PiumaAV - scegli la cartella da segnare come sicura")
                else:
                    path = ex.pick_file("PiumaAV - scegli il file da segnare come sicuro")
                if not path:
                    return
                if kind == "folder":
                    msg = (f"Segnare come sicura questa cartella con tutto il suo contenuto?\n{path}\n\n"
                           "PiumaAV smettera' di controllarla: eventuali virus li' dentro non verranno trovati.")
                else:
                    msg = (f"Segnare come sicuro questo file?\n{path}\n\n"
                           "PiumaAV non lo blocchera' ne' segnalera' piu', anche se viene spostato. "
                           "Se il file cambia verra' controllato di nuovo. Continuare?")
                risk = tr.risky_reason(path)
                if risk:
                    msg = f"ATTENZIONE: {risk}.\n\n" + msg
                if not pz.confirm(msg, yes="Segna come sicuro"):
                    return
                try:
                    what, added = tr.mark_safe(cfg.data_dir, path)
                except OSError as exc:
                    log.error("file sicuro non salvato: %s", exc)
                    notify("PiumaAV", "Non salvato: servono i permessi di amministratore")
                    return
                if added:
                    history.record(cfg.data_dir, path, "-", "menu dell'icona",
                                   f"{what} segnato come sicuro dall'utente")
                notify("PiumaAV", (f"Segnato come sicuro: {path}" if added
                                   else f"Era gia' segnato come sicuro: {path}"))
                icon.update_menu()
            threading.Thread(target=run, daemon=True).start()
        return action

    def safe_items():
        yield pystray.MenuItem("Segna un file come sicuro...", safe_pick("file"))
        yield pystray.MenuItem("Segna una cartella come sicura (con tutto il contenuto)...", safe_pick("folder"))
        yield pystray.MenuItem("Apri l'elenco nella finestra...", open_window("sicuri"))
        yield pystray.Menu.SEPARATOR
        files = tr.trusted(cfg.data_dir)
        folders = ex.read_exclusions(cfg.data_dir)
        if not files and not folders and not cfg.exclude:
            yield pystray.MenuItem("Nessun file o cartella segnato come sicuro", None, enabled=False)

        def remove(key, folder):
            def _do(icon, item):
                try:
                    if folder:
                        ex.remove_exclusion(cfg.data_dir, key)
                    else:
                        tr.untrust(cfg.data_dir, key)
                except OSError as exc:
                    log.error("file sicuro non tolto: %s", exc)
                    notify("PiumaAV", "Non tolto: servono i permessi di amministratore")
                    return
                notify("PiumaAV", "Verra' di nuovo controllato")
                icon.update_menu()
            return _do
        for p in folders[-20:]:
            yield pystray.MenuItem(f"Cartella: {p}" if os.path.isdir(p) else p, pystray.Menu(
                pystray.MenuItem("Non considerarla piu' sicura (torna a controllarla)", remove(p, True))))
        for digest, p in list(files.items())[-20:]:
            yield pystray.MenuItem(f"File: {os.path.basename(p)}  ({os.path.dirname(p)})", pystray.Menu(
                pystray.MenuItem("Non considerarlo piu' sicuro (torna a controllarlo)", remove(digest, False))))
        for p in cfg.exclude:
            yield pystray.MenuItem(f"{p} (dal file di configurazione)", None, enabled=False)

    menu = pystray.Menu(
        pystray.MenuItem(lambda item: f"PiumaAV versione {__version__}"
                         + (f" (aggiornato il {format_when(program_updated(cfg))})" if program_updated(cfg) else ""),
                         None, enabled=False),
        pystray.MenuItem(new_version_label, bg(install_new_version),
                         visible=lambda item: su.available(cfg) is not None),
        pystray.MenuItem(lambda item: "Novita' della versione " + (su.available(cfg) or su.Release("")).version,
                         lambda i, it: su.open_page((su.available(cfg) or su.Release("")).page),
                         visible=lambda item: su.available(cfg) is not None),
        pystray.MenuItem(lambda item: "Firme aggiornate: " + format_when(last_update(cfg))
                         + (" - non aggiornate da oltre 2 giorni!" if is_stale(cfg) else ""),
                         None, enabled=False),
        pystray.MenuItem(lambda item: "Protezione " + pz.describe(pz.status(cfg.data_dir)), None, enabled=False),
        pystray.MenuItem("Apri PiumaAV (minacce e quarantena)", open_window("quarantena"), default=True),
        pystray.MenuItem("Disattiva protezione", pystray.Menu(
            pystray.MenuItem("Per 15 minuti", pause_for("per 15 minuti", 15 * 60)),
            pystray.MenuItem("Per 30 minuti", pause_for("per 30 minuti", 30 * 60)),
            pystray.MenuItem("Per 1 ora", pause_for("per 1 ora", 3600)),
            pystray.MenuItem("Fino al riavvio del PC", pause_for("fino al riavvio del PC", "reboot")),
        )),
        pystray.MenuItem("Riattiva ora", resume_now, visible=is_paused_item),
        pystray.Menu.SEPARATOR,
        pystray.MenuItem(lambda item: scans.status_text(), None, enabled=False,
                         visible=lambda item: scans.running),
        pystray.MenuItem("Interrompi la scansione", lambda i, it: scans.stop(),
                         visible=lambda item: scans.running),
        pystray.MenuItem("Scansione rapida", scan_action("files", cfg.quick_scan_paths, "scansione rapida"),
                         enabled=not_running),
        pystray.MenuItem("Scansiona", pystray.Menu(
            pystray.MenuItem("Scansione rapida (cartelle a rischio)",
                             scan_action("files", cfg.quick_scan_paths, "scansione rapida")),
            pystray.MenuItem("Un disco intero", pystray.Menu(drive_items)),
            pystray.MenuItem("Una cartella a scelta...", scan_folder),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("Programmi aperti (processi)",
                             scan_action("processes", label="controllo dei programmi aperti")),
            pystray.MenuItem("Programmi aperti e memoria (piu' lenta)",
                             scan_action("memory", label="controllo di programmi aperti e memoria")),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("Solo segnalazione (non spostare nulla in quarantena)", toggle_report_only,
                             checked=lambda item: scans.report_only),
        ), enabled=not_running),
        pystray.MenuItem("Aggiorna firme ora", bg(update_now)),
        pystray.MenuItem("Cerca una nuova versione di PiumaAV", bg(check_program_now)),
        pystray.MenuItem(lambda item: "Aggiornamento automatico: " + describe_interval(cfg.update.interval_hours),
                         pystray.Menu(*[
                             pystray.MenuItem(interval_label(h), interval_action(h), radio=True,
                                              checked=lambda item, h=h: cfg.update.interval_hours == h)
                             for h in INTERVAL_CHOICES])),
        pystray.MenuItem("Modalita' leggera (senza ClamAV, ~1 GB RAM in meno)", toggle_mode,
                         checked=lambda item: cfg.mode == "leggera"),
        pystray.MenuItem("File e cartelle sicuri (mai bloccati)", pystray.Menu(safe_items)),
        pystray.MenuItem("Programmi bloccati da Internet", pystray.Menu(firewall_items),
                         visible=lambda item: IS_WINDOWS and cfg.protection.network_guard),
        pystray.MenuItem("Quarantena (ripristina o elimina)", open_window("quarantena")),
        pystray.MenuItem("Minacce trovate", open_window("minacce")),
        pystray.MenuItem("Apri log", lambda i, it: _open(cfg.log_dir / "piuma.log")),
        pystray.Menu.SEPARATOR,
        pystray.MenuItem("Esci", quit_),
    )
    icon = pystray.Icon("PiumaAV", _icon_image(_color()), _title("protetto"), menu)
    icon_ref.append(icon)
    icon.run(setup=watch_pause)
    return 0
