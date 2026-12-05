"""Interfaccia a riga di comando di PiumaAV."""

from __future__ import annotations

import argparse
import datetime as dt
import logging
import logging.handlers
import os
import sys
from pathlib import Path

from . import APP_NAME, __version__
from .config import Config, default_config_path, load_config


def setup_logging(cfg: Config, verbose: bool) -> None:
    root = logging.getLogger()
    root.setLevel(logging.DEBUG if verbose else logging.INFO)
    fmt = logging.Formatter("%(asctime)s %(levelname)-7s %(message)s", "%Y-%m-%d %H:%M:%S")
    try:
        cfg.log_dir.mkdir(parents=True, exist_ok=True)
        fh = logging.handlers.RotatingFileHandler(cfg.log_dir / "piuma.log", maxBytes=2_000_000,
                                                  backupCount=3, encoding="utf-8")
        fh.setFormatter(fmt)
        root.addHandler(fh)
    except OSError:
        pass        # utente senza permessi sul log (es. scansione dal menu di Esplora risorse)
    if sys.stderr is not None:          # assente con pythonw / eseguibile senza console
        sh = logging.StreamHandler()
        sh.setFormatter(fmt)
        root.addHandler(sh)


def cmd_scan(cfg: Config, args) -> int:
    from .engine import create_engine
    from .scanner import Scanner

    if args.processes:
        from .procscan import scan_processes
        if args.report_only:
            cfg.action = "report"
            cfg.processes.kill_infected = False
        scanner = Scanner(cfg, create_engine(cfg.engine, cfg.data_dir, cfg.reputation))
        prep = scan_processes(cfg, scanner, memory=args.memory or None)
        print(f"Processi: {prep.processes}, file in uso analizzati: {prep.files}")
        for path, sig, pids, action in prep.threats:
            print(f"  [!] {path}\n      {sig} (PID {pids}) -> {action}")
        for m in prep.memory:
            print(f"  [memoria] {m}")
        print("Nessuna minaccia nei processi." if not (prep.threats or prep.memory) else "")
        return 1 if prep.threats or prep.memory else 0
    paths = args.paths or (cfg.quick_scan_paths if args.quick else None)
    if not paths:
        print("Indica almeno una cartella/disco da scansionare, oppure usa --quick.", file=sys.stderr)
        return 2
    if args.report_only:
        cfg.action = "report"
    scanner = Scanner(cfg, create_engine(cfg.engine, cfg.data_dir, cfg.reputation))
    count = 0
    clr = "\r\033[K" if sys.stdout.isatty() else ""

    def progress(res):
        nonlocal count
        count += 1
        if res.infected:
            print(f"{clr}[!] {res.path}: {res.signature}")
        elif count % 50 == 0 and sys.stdout.isatty():
            print(f"{clr}{count} file analizzati... {res.path[-70:]}", end="", flush=True)

    report = scanner.scan_paths(paths, progress)
    print(f"{clr}\n=== Riepilogo ===\nFile analizzati: {report.scanned}\n"
          f"Minacce: {len(report.threats)}\nErrori/illeggibili: {report.errors}\n"
          f"Durata: {report.duration:.1f}s")
    for path, sig, action in report.threats:
        print(f"  - {path}\n    {sig} -> {action}")
    return 1 if report.threats else 0


def cmd_run(cfg: Config, args) -> int:
    from .service import Service
    Service(cfg).run()
    return 0


def cmd_update(cfg: Config, args) -> int:
    from .engine import ClamdEngine
    from .feeds import update_all
    from .updater import update_signatures
    clamd = ClamdEngine(cfg.engine)
    from . import blocklist
    ok = update_signatures(cfg.update, None)
    update_all(cfg)
    if cfg.protection.domain_blocking:
        blocklist.update(cfg)
    if clamd.ping():
        clamd.reload()
    if ok:
        from .service import _State, format_when
        st = _State(cfg.state_file)
        st.mark("update")
        print("Firme aggiornate il", format_when(st.last("update")))
    return 0 if ok else 1


def cmd_quarantine(cfg: Config, args) -> int:
    from .quarantine import Quarantine
    q = Quarantine(cfg.quarantine_dir)
    if args.qaction == "list":
        items = q.list()
        if not items:
            print("La quarantena e' vuota.")
        for e in items:
            when = dt.datetime.fromtimestamp(e.quarantined_at).strftime("%Y-%m-%d %H:%M")
            print(f"{e.id}  {when}  {e.signature}\n    {e.original_path}")
    elif args.qaction == "restore":
        from .quarantine import trust
        entry = q._get(args.id)
        dest = q.restore(args.id, args.to)
        trust(cfg.data_dir, entry.sha256, dest)     # altrimenti il tempo reale lo rimette in quarantena
        print("Ripristinato in:", dest)
    elif args.qaction == "delete":
        q.delete(args.id)
        print("Eliminato definitivamente.")
    return 0


def cmd_status(cfg: Config, args) -> int:
    import json
    from .engine import ClamdEngine, find_binary
    from .quarantine import Quarantine
    clamd = ClamdEngine(cfg.engine)
    print(f"{APP_NAME} {__version__}")
    print("Configurazione :", args.config or default_config_path())
    print("Cartella dati  :", cfg.data_dir)
    print("clamd          :", clamd.version() if clamd.ping() else "non attivo")
    print("clamscan       :", find_binary("clamscan", cfg.engine.clamscan_path) or "NON TROVATO")
    print("freshclam      :", find_binary("freshclam", cfg.update.freshclam_path) or "NON TROVATO")
    from . import pause
    print("Protezione     :", pause.describe(pause.status(cfg.data_dir)))
    print("Modalita'      :", cfg.mode)
    print("Motori attivi  :", ", ".join(cfg.engine.engines))
    print("Tempo reale    :", ", ".join(cfg.realtime.paths) if cfg.realtime.enabled else "disattivato")
    from .service import format_when, last_update, program_updated
    installed = program_updated(cfg)
    print("Programma      :", f"versione {__version__}, aggiornato il {format_when(installed)}"
          if installed else f"versione {__version__} (data registrata al primo avvio della protezione)")
    print("Firme aggiornate:", format_when(last_update(cfg)))
    from .selfupdate import available
    newer = available(cfg)
    if newer:
        print("Nuova versione :", f"{newer.version} disponibile (piuma version --install)")
    print("In quarantena  :", len(Quarantine(cfg.quarantine_dir).list()))
    return 0


def cmd_version(cfg: Config, args) -> int:
    from . import selfupdate as su
    from .service import format_when
    print(f"{APP_NAME} {__version__}")
    if not (args.check or args.install):
        rel = su.available(cfg)
        print("Ultimo controllo:", format_when(su.last_check(cfg)))
        if rel:
            print(f"Nuova versione disponibile: {rel.version}  ({rel.page})")
            print("Per installarla: piuma version --install")
        return 0
    rel = su.check(cfg)
    if not rel:
        print("Hai gia' l'ultima versione.")
        return 0
    print(f"Nuova versione disponibile: {rel.version}  ({rel.page})")
    if not args.install:
        print("Per installarla: piuma version --install")
        return 0
    path, note = su.download_installer(cfg, rel)
    print(f"Installer scaricato in {path}\nVerifica: {note}")
    su.launch_installer(path)
    print("Installer avviato: conferma la richiesta di Windows per proseguire.")
    return 0


def cmd_watchdog(cfg: Config, args) -> int:
    from .selfprotect import watchdog
    return watchdog(cfg)


def cmd_integrity(cfg: Config, args) -> int:
    from .selfprotect import Integrity
    integ = Integrity(cfg)
    if args.record:
        print(f"Registrati {integ.record()} file come integri.")
        return 0
    problems = integ.verify()
    if not integ.manifest.exists():
        print("Nessun elenco d'integrita': eseguire 'piuma integrity --record'.")
        return 2
    for p in problems:
        print("  !", p)
    print("Tutto integro." if not problems else f"{len(problems)} problemi trovati.")
    return 1 if problems else 0


def cmd_autostart(cfg: Config, args) -> int:
    from .autostart import AutostartMonitor, collect
    mon = AutostartMonitor(cfg)
    if args.aaction == "list":
        for k, v in sorted(collect().items()):
            print(f"{k}\n    {v}")
    elif args.aaction == "accept":
        print(f"Fotografia aggiornata: {mon.accept()} voci considerate legittime.")
    else:
        changes = mon.check()
        for kind, k, v in changes:
            print(f"{kind:10} {k}\n           {v}")
        print("Nessuna modifica." if not changes else f"{len(changes)} modifiche (ora accettate).")
    return 0


def cmd_blocklist(cfg: Config, args) -> int:
    from . import blocklist
    if args.baction == "remove":
        blocklist.remove(cfg)
        print("Sezione PiumaAV rimossa dal file hosts.")
        return 0
    cfg.protection.domain_blocking = True
    return 0 if blocklist.update(cfg) else 1


def cmd_firewall(cfg: Config, args) -> int:
    from .netguard import NetGuard
    ng = NetGuard(cfg)
    if args.faction == "allow":
        if not args.path:
            print("Indica il percorso del programma da consentire.", file=sys.stderr)
            return 2
        ng.allow(args.path)
        print(f"Consentito: {args.path}")
    elif args.faction == "reset":
        ok = ng.reset()
        print("Tolte tutte le regole di blocco di PiumaAV." if ok else "Errore nel togliere le regole (serve l'amministratore).")
        return 0 if ok else 1
    else:
        items = ng.blocked()
        print("Programmi bloccati da Internet:" if items else "Nessun programma bloccato.")
        for p in items:
            print(f"  {p}")
    return 0


def cmd_exclude(cfg: Config, args) -> int:
    from . import exclusions as ex
    if args.eaction in ("add", "remove") and not args.path:
        print("Indica la cartella o il file.", file=sys.stderr)
        return 2
    try:
        if args.eaction == "add":
            if not os.path.exists(args.path):
                print(f"Percorso inesistente: {args.path}", file=sys.stderr)
                return 2
            risk = ex.risky_reason(args.path)
            if risk:
                print(f"Attenzione: {risk}.")
            print(("Escluso: " if ex.add_exclusion(cfg.data_dir, args.path) else "Gia' escluso: ") + args.path)
        elif args.eaction == "remove":
            ok = ex.remove_exclusion(cfg.data_dir, args.path)
            print(("Tolto dalle esclusioni: " if ok else "Non era escluso: ") + args.path)
            return 0 if ok else 1
        else:
            mine = ex.read_exclusions(cfg.data_dir)
            print("Cartelle e file non controllati:" if mine or cfg.exclude else "Nessuna esclusione.")
            for p in mine:
                print(f"  {p}")
            for p in cfg.exclude:
                print(f"  {p}  (dal file di configurazione)")
    except PermissionError:
        print("Servono i privilegi di amministratore per cambiare le esclusioni.")
        return 3
    return 0


def cmd_trust(cfg: Config, args) -> int:
    from . import history
    from . import trusted as tr
    if args.taction in ("add", "remove") and not args.path:
        print("Indica il file o la cartella.", file=sys.stderr)
        return 2
    try:
        if args.taction == "add":
            if not os.path.exists(args.path):
                print(f"Percorso inesistente: {args.path}", file=sys.stderr)
                return 2
            risk = tr.risky_reason(args.path)
            if risk:
                print(f"Attenzione: {risk}.")
            kind, added = tr.mark_safe(cfg.data_dir, args.path)
            what = "Cartella segnata come sicura (con tutto il contenuto): " if kind == "cartella" \
                else "File segnato come sicuro: "
            if added:
                history.record(cfg.data_dir, os.path.abspath(args.path), "-", "riga di comando",
                               f"{kind} segnato come sicuro dall'utente")
            print((what if added else "Era gia' segnato come sicuro: ") + args.path)
        elif args.taction == "remove":
            ok = tr.unmark_safe(cfg.data_dir, args.path)
            print(("Non piu' considerato sicuro: " if ok else "Non era segnato come sicuro: ") + args.path)
            return 0 if ok else 1
        else:
            files = tr.trusted(cfg.data_dir)
            folders = tr.safe_folders(cfg)
            if not files and not folders:
                print("Nessun file o cartella segnato come sicuro.")
            if files:
                print("File sicuri (riconosciuti dal contenuto, anche se spostati):")
                for digest, path in files.items():
                    print(f"  {path}\n    sha256 {digest}")
            if folders:
                print("Cartelle e file sicuri per percorso (non vengono controllati):")
                for p in tr.read_folders_with_origin(cfg):
                    print(f"  {p}")
    except FileNotFoundError:
        print(f"Percorso inesistente: {args.path}", file=sys.stderr)
        return 2
    except PermissionError:
        print("Servono i privilegi di amministratore per cambiare i file sicuri.")
        return 3
    return 0


def cmd_mode(cfg: Config, args) -> int:
    from .mode import set_mode
    if not args.mode:
        print(f"Modalita' attuale: {cfg.mode} (motori: {', '.join(cfg.engine.engines)})")
        return 0
    if args.mode == cfg.mode:
        print(f"Gia' in modalita' {cfg.mode}.")
        return 0
    ok = set_mode(cfg.data_dir, args.mode)
    print(f"Modalita' {args.mode} impostata." + ("" if ok else " Attenzione: servizio clamd non modificato (serve un terminale da amministratore)."))
    if args.mode == "leggera":
        print("Scarico l'archivio hash per il motore leggero...")
        from .feeds import update_malwarebazaar
        update_malwarebazaar(load_config(args.config))
    from .selfprotect import restart_service
    print("Riavvio la protezione..." if restart_service() else "Riavvia PiumaAV per applicare la modifica.")
    return 0


def cmd_pause(cfg: Config, args) -> int:
    from . import pause
    try:
        dur = pause.parse_duration(args.duration)
    except ValueError as exc:
        print(exc)
        return 2
    try:
        pause.pause(cfg.data_dir, dur)
    except PermissionError:
        print("Servono i privilegi di amministratore per sospendere la protezione.")
        return 3
    print("Protezione", pause.describe(pause.status(cfg.data_dir)))
    return 0


def cmd_resume(cfg: Config, args) -> int:
    from . import pause
    pause.resume(cfg.data_dir)
    print("Protezione riattivata.")
    return 0


def cmd_explorer(cfg: Config, args) -> int:
    from . import explorer
    if args.eaction == "install":
        for key in explorer.install():
            print("  HKCU\\" + key)
        print(f"Voce '{explorer.LABEL}' aggiunta al tasto destro di Esplora risorse "
              "(su Windows 11: 'Mostra altre opzioni').")
    elif args.eaction == "remove":
        explorer.remove()
        print(f"Voce '{explorer.LABEL}' tolta dal menu.")
    else:
        print("Voce nel menu:", "presente" if explorer.installed() else "assente")
    return 0


def cmd_explorer_scan(cfg: Config, args) -> int:
    from .explorer import run_menu_scan
    try:
        return run_menu_scan(cfg, args.paths, pause=not args.no_pause, use_batch=not args.no_batch)
    except Exception as exc:     # la finestra non deve chiudersi senza spiegazioni
        logging.getLogger(__name__).exception("scansione dal menu non riuscita")
        print(f"\nScansione non riuscita: {exc}")
        if not args.no_pause:
            try:
                input("Premi Invio per chiudere.")
            except EOFError:
                pass
        return 3


def cmd_explorer_trust(cfg: Config, args) -> int:
    from .explorer import run_menu_trust
    try:
        return run_menu_trust(cfg, args.paths, pause=not args.no_pause, use_batch=not args.no_batch,
                              confirmed=args.confirmed)
    except Exception as exc:     # la finestra non deve chiudersi senza spiegazioni
        logging.getLogger(__name__).exception("segna come sicuro dal menu non riuscito")
        print(f"\nOperazione non riuscita: {exc}")
        if not args.no_pause:
            try:
                input("Premi Invio per chiudere.")
            except EOFError:
                pass
        return 3


def cmd_tray(cfg: Config, args) -> int:
    from .tray import run_tray
    return run_tray(cfg)


def cmd_window(cfg: Config, args) -> int:
    from .statuswin import run_window
    return run_window(cfg, args.scheda)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="piuma", description=f"{APP_NAME} - antivirus leggero basato su ClamAV")
    p.add_argument("--config", type=Path, help="file di configurazione TOML")
    p.add_argument("-v", "--verbose", action="store_true")
    p.add_argument("--version", action="version", version=f"{APP_NAME} {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="scansiona cartelle, file o interi dischi")
    s.add_argument("paths", nargs="*", help=r"es. C:\  D:\Download  /home/utente")
    s.add_argument("--quick", action="store_true", help="scansione rapida delle cartelle a rischio")
    s.add_argument("--report-only", action="store_true", help="segnala soltanto, non spostare/eliminare")
    s.add_argument("--processes", action="store_true", help="controlla i processi in esecuzione e le librerie caricate")
    s.add_argument("--memory", action="store_true", help="con --processes: analizza anche la memoria (Windows)")
    s.set_defaults(func=cmd_scan)

    sub.add_parser("run", help="avvia il servizio (tempo reale + aggiornamenti + pianificazioni)").set_defaults(func=cmd_run)
    sub.add_parser("tray", help="avvia il servizio con icona nell'area di notifica").set_defaults(func=cmd_tray)
    fi = sub.add_parser("finestra", help="finestra di stato: minacce trovate e quarantena")
    fi.add_argument("--scheda", choices=["quarantena", "minacce", "sicuri"], default="quarantena")
    fi.set_defaults(func=cmd_window)
    sub.add_parser("update", help="aggiorna subito le firme").set_defaults(func=cmd_update)
    sub.add_parser("status", help="mostra lo stato").set_defaults(func=cmd_status)
    ve = sub.add_parser("version", help="versione installata e controllo di una nuova versione di PiumaAV")
    ve.add_argument("--check", action="store_true", help="controlla subito su GitHub")
    ve.add_argument("--install", action="store_true",
                    help="scarica la nuova versione, verificala (SHA-256 e firma) e avvia l'installer")
    ve.set_defaults(func=cmd_version)

    md = sub.add_parser("mode", help="modalita' completa (con ClamAV) o leggera (senza, ~1 GB di RAM in meno)")
    md.add_argument("mode", nargs="?", choices=["completa", "leggera"])
    md.set_defaults(func=cmd_mode)
    pa = sub.add_parser("pause", help="sospende la protezione: 15m, 30m, 1h o reboot (fino al riavvio)")
    pa.add_argument("duration")
    pa.set_defaults(func=cmd_pause)
    sub.add_parser("resume", help="riattiva subito la protezione").set_defaults(func=cmd_resume)
    sub.add_parser("watchdog", help="riavvia la protezione se si e' fermata (uso interno)").set_defaults(func=cmd_watchdog)
    ig = sub.add_parser("integrity", help="controlla che PiumaAV e le firme non siano stati manomessi")
    ig.add_argument("--record", action="store_true", help="registra lo stato attuale come integro")
    ig.set_defaults(func=cmd_integrity)
    au = sub.add_parser("autostart", help="programmi ad avvio automatico")
    au.add_argument("aaction", choices=["check", "list", "accept"], nargs="?", default="check")
    au.set_defaults(func=cmd_autostart)
    bl = sub.add_parser("blocklist", help="blocco dei siti malevoli (file hosts)")
    bl.add_argument("baction", choices=["update", "remove"], nargs="?", default="update")
    bl.set_defaults(func=cmd_blocklist)

    fw = sub.add_parser("firewall", help="programmi sconosciuti bloccati da Internet (Windows)")
    fw.add_argument("faction", choices=["list", "allow", "reset"], nargs="?", default="list")
    fw.add_argument("path", nargs="?")
    fw.set_defaults(func=cmd_firewall)

    ex = sub.add_parser("exclude", help="cartelle e file da non controllare: list, add, remove")
    ex.add_argument("eaction", choices=["list", "add", "remove"], nargs="?", default="list")
    ex.add_argument("path", nargs="?")
    ex.set_defaults(func=cmd_exclude)

    tp = sub.add_parser("trust", aliases=["sicuri"],
                        help="file e cartelle sicuri, mai bloccati ne' segnalati: list, add, remove")
    tp.add_argument("taction", choices=["list", "add", "remove"], nargs="?", default="list")
    tp.add_argument("path", nargs="?", help="file, cartella o (per remove) impronta sha256")
    tp.set_defaults(func=cmd_trust)

    xp = sub.add_parser("explorer", help="voci 'Scansiona con PiumaAV' e 'Segna come sicuro' nel tasto destro di Esplora risorse")
    xp.add_argument("eaction", choices=["install", "remove", "status"], nargs="?", default="status")
    xp.set_defaults(func=cmd_explorer)
    es = sub.add_parser("explorer-scan", help="scansione avviata dal menu di Esplora risorse (uso interno)")
    es.add_argument("paths", nargs="+")
    es.add_argument("--no-batch", action="store_true", help="non raccogliere gli altri elementi selezionati")
    es.add_argument("--no-pause", action="store_true", help="non attendere Invio alla fine")
    es.set_defaults(func=cmd_explorer_scan)
    et = sub.add_parser("explorer-trust", help="'Segna come sicuro' dal menu di Esplora risorse (uso interno)")
    et.add_argument("paths", nargs="+")
    et.add_argument("--no-batch", action="store_true", help="non raccogliere gli altri elementi selezionati")
    et.add_argument("--no-pause", action="store_true", help="non attendere Invio alla fine")
    et.add_argument("--confirmed", action="store_true", help="l'utente ha gia' confermato (dopo UAC)")
    et.set_defaults(func=cmd_explorer_trust)

    q = sub.add_parser("quarantine", help="gestisce la quarantena")
    qs = q.add_subparsers(dest="qaction", required=True)
    qs.add_parser("list")
    r = qs.add_parser("restore")
    r.add_argument("id")
    r.add_argument("--to", help="percorso alternativo di ripristino")
    d = qs.add_parser("delete")
    d.add_argument("id")
    q.set_defaults(func=cmd_quarantine)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    cfg = load_config(args.config)
    setup_logging(cfg, args.verbose)
    try:
        return args.func(cfg, args)
    except KeyboardInterrupt:
        return 130
    except Exception as exc:  # messaggio leggibile invece di uno stack trace
        logging.getLogger(__name__).error("%s", exc, exc_info=args.verbose)
        return 3
