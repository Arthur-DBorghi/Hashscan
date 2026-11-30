"""Linha de comando: hashscan scan <pasta>."""

import argparse
import json
import sys
import time
from collections import Counter
from pathlib import Path

from . import __version__
from . import allowlist
from .db import HashDB, default_db_path
from .feeds import TooSoon, get_auth_key, read_hashes_file, update_from_malwarebazaar
from .parallel import MODES, mode_settings, scan_parallel
from .progress import Progress
from .scanner import scan
from .yara_engine import RulesError, YaraEngine
from .walker import DEFAULT_EXCLUDES

EXIT_CLEAN = 0
EXIT_FLAGGED = 1
EXIT_ERROR = 2


def _parse_size(text: str) -> int:
    units = {"k": 1024, "m": 1024**2, "g": 1024**3}
    text = text.strip().lower().removesuffix("b")
    if text and text[-1] in units:
        return int(float(text[:-1]) * units[text[-1]])
    return int(text)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hashscan",
        description="Scanner de arquivos para estudo. Não é antivírus.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="varre uma pasta ou arquivo")
    p_scan.add_argument("path", type=Path)
    p_scan.add_argument(
        "--exclude", action="append", default=[], metavar="PADRÃO",
        help="nome ou padrão a ignorar (pode repetir). Ex.: --exclude '*.log'",
    )
    p_scan.add_argument("--max-size", type=_parse_size, metavar="TAMANHO",
                        help="ignora arquivos maiores que isso. Ex.: 50M")
    p_scan.add_argument("--json", type=Path, metavar="ARQUIVO",
                        help="salva o relatório em JSON")
    out = p_scan.add_mutually_exclusive_group()
    out.add_argument("-a", "--all", action="store_true",
                     help="lista todos os arquivos com o SHA-256 (padrão: só os suspeitos)")
    out.add_argument("-q", "--quiet", action="store_true",
                     help="mostra só o resumo")
    p_scan.add_argument("--no-progress", action="store_true",
                        help="não mostra a linha de progresso")
    p_scan.add_argument("--db", type=Path, help="base de hashes (padrão: ~/.hashscan/hashes.db)")
    p_scan.add_argument("--no-db", action="store_true", help="não consulta a base de hashes")
    p_scan.add_argument("--rules", type=Path, metavar="PASTA",
                        help="pasta com regras .yar/.yara (padrão: regras do hashscan)")
    p_scan.add_argument("--no-yara", action="store_true", help="não aplica regras YARA")
    p_scan.add_argument("--no-allowlist", action="store_true",
                        help="ignora a lista de confiáveis (~/.hashscan/confiaveis.json)")
    p_scan.add_argument("--no-heuristics", action="store_true",
                        help="não aplica as heurísticas (nome, tipo real, entropia)")
    p_scan.add_argument("--yara-max-size", type=_parse_size, default=16 * 1024**2, metavar="TAMANHO",
                        help="arquivos maiores só passam pelo hash (padrão: 16M; 0 = sem limite)")
    p_scan.add_argument("--modo", choices=MODES,
                        help="suave (1 processo, prioridade baixa), equilibrado ou rapido "
                             "(vários processos). Sem isso, roda num processo só.")
    p_scan.add_argument("-j", "--workers", type=int, metavar="N",
                        help="número de processos (sobrepõe o do --modo)")

    p_rules = sub.add_parser("rules", help="lista as regras YARA carregadas")
    p_rules.add_argument("--rules", type=Path, metavar="PASTA")

    p_up = sub.add_parser("update-db", help="atualiza a base de hashes conhecidos")
    p_up.add_argument("--db", type=Path, help="base de hashes (padrão: ~/.hashscan/hashes.db)")
    src = p_up.add_mutually_exclusive_group()
    src.add_argument("--source", choices=["recent", "full"], default="recent",
                     help="lista do MalwareBazaar: recent (48h) ou full (completa)")
    src.add_argument("--file", type=Path, metavar="ARQUIVO",
                     help="importa de um arquivo local (TXT, CSV ou ZIP)")
    p_up.add_argument("--auth-key", help="Auth-Key do abuse.ch (ou variável ABUSECH_AUTH_KEY)")

    p_allow = sub.add_parser("allowlist", help="lista de arquivos confiáveis (exportada pelo painel)")
    allow_sub = p_allow.add_subparsers(dest="allow_cmd", required=True)
    a_imp = allow_sub.add_parser("import", help="importa o .json exportado pelo painel")
    a_imp.add_argument("file", type=Path)
    allow_sub.add_parser("list", help="mostra os confiáveis")
    a_rm = allow_sub.add_parser("remove", help="tira um arquivo da lista (pelo SHA-256)")
    a_rm.add_argument("sha256")

    p_sam = sub.add_parser("amostras", help="gera 300 arquivos inofensivos para testar o hashscan")
    p_sam.add_argument("destino", type=Path, help="pasta de destino (recebe amostras/ e GABARITO.csv)")
    p_sam.add_argument("--eicar", action="store_true",
                       help="inclui 3 arquivos EICAR (o antivírus do Windows pode apagá-los)")
    p_sam.add_argument("--zip", action="store_true", help="também cria <destino>.zip")

    p_info = sub.add_parser("db-info", help="mostra o tamanho e a data da base")
    p_info.add_argument("--db", type=Path)
    return parser


def cmd_scan(args) -> int:
    if not args.path.exists():
        print(f"erro: caminho não existe: {args.path}", file=sys.stderr)
        return EXIT_ERROR

    excludes = DEFAULT_EXCLUDES + tuple(args.exclude)

    db = None
    if not args.no_db:
        db_path = args.db or default_db_path()
        if db_path.exists():
            db = HashDB(db_path)
        else:
            print(f"aviso: base de hashes não encontrada ({db_path}). "
                  "Rode 'hashscan update-db'. Seguindo sem a base (só YARA).", file=sys.stderr)

    yara = None
    if not args.no_yara:
        try:
            yara = YaraEngine(args.rules, args.yara_max_size or None)
        except RulesError as e:
            print(f"erro: {e}", file=sys.stderr)
            if db:
                db.close()
            return EXIT_ERROR

    progress = Progress(enabled=False if (args.no_progress or args.quiet) else None)

    def on_file(result):
        progress.update(result.path, flagged=bool(result.findings))
        if args.all:
            progress.clear()
            print(f"{result.sha256}  {result.path}")
        if result.findings and not args.quiet:
            progress.clear()
            for f in result.findings:
                sev = f.get("severity", "?").upper()
                print(f"[!] {sev:<6} {result.path}: {f['detail']}")

    trusted = {} if args.no_allowlist else allowlist.load()
    started = time.monotonic()
    try:
        if args.modo or args.workers:
            workers, priority = mode_settings(args.modo or "rapido")
            workers = max(1, args.workers or workers)
            if db:
                db.close()
                db = None
            report = scan_parallel(
                args.path, workers=workers, priority=priority if args.modo else "normal",
                excludes=excludes, max_size=args.max_size,
                db_path=None if args.no_db else (args.db or default_db_path()),
                rules_dir=args.rules, use_yara=not args.no_yara, on_file=on_file,
                yara_max_size=args.yara_max_size or None,
                use_heuristics=not args.no_heuristics, trusted=trusted)
        else:
            report = scan(args.path, excludes=excludes, max_size=args.max_size,
                          on_file=on_file, hash_db=db, yara=yara,
                          use_heuristics=not args.no_heuristics, trusted=trusted)
    finally:
        if db:
            db.close()
        progress.clear()
    elapsed = time.monotonic() - started

    if args.json:
        args.json.write_text(json.dumps(report.to_dict(), indent=2, ensure_ascii=False),
                             encoding="utf-8")

    print_summary(report, elapsed)
    return EXIT_FLAGGED if report.flagged else EXIT_CLEAN


SEVERITY_ORDER = ("high", "medium", "low", "info", "unknown")


def print_summary(report, elapsed: float) -> None:
    s = report.to_dict()["summary"]
    rate = s["scanned"] / elapsed if elapsed > 0 else 0
    lines = [
        "",
        f"{s['scanned']} arquivo(s) escaneado(s) em {elapsed:.1f} s "
        f"({rate:.0f}/s), {s['skipped']} ignorado(s), {s['flagged']} suspeito(s).",
    ]
    sev = Counter(f.get("severity", "unknown") for r in report.flagged for f in r.findings)
    if sev:
        ordered = sorted(sev.items(), key=lambda kv: SEVERITY_ORDER.index(kv[0])
                         if kv[0] in SEVERITY_ORDER else len(SEVERITY_ORDER))
        lines.append("Alertas: " + ", ".join(f"{n} {k}" for k, n in ordered))
    print("\n".join(lines), file=sys.stderr)


def cmd_update_db(args) -> int:
    db_path = args.db or default_db_path()
    if args.file:
        if not args.file.exists():
            print(f"erro: arquivo não existe: {args.file}", file=sys.stderr)
            return EXIT_ERROR
        hashes, source = read_hashes_file(args.file), f"arquivo:{args.file.name}"
    else:
        key = get_auth_key(args.auth_key)
        if not key:
            print("erro: o MalwareBazaar exige uma Auth-Key gratuita (https://auth.abuse.ch/).\n"
                  "Use --auth-key CHAVE ou a variável ABUSECH_AUTH_KEY, "
                  "ou importe um arquivo com --file.", file=sys.stderr)
            return EXIT_ERROR
        try:
            with HashDB(db_path) as db:
                new = update_from_malwarebazaar(db, args.source, key)
                total = db.count()
        except TooSoon as e:
            print(str(e))
            return EXIT_CLEAN
        except OSError as e:
            print(f"erro ao baixar a lista: {e}", file=sys.stderr)
            return EXIT_ERROR
        print(f"{new} hash(es) novo(s). Base com {total} hash(es) em {db_path}.")
        return EXIT_CLEAN
    try:
        with HashDB(db_path) as db:
            new = db.add_many(hashes, source)
            total = db.count()
    except OSError as e:
        print(f"erro ao baixar/ler a lista: {e}", file=sys.stderr)
        return EXIT_ERROR
    print(f"{new} hash(es) novo(s). Base com {total} hash(es) em {db_path}.")
    return EXIT_CLEAN


def cmd_allowlist(args) -> int:
    if args.allow_cmd == "import":
        try:
            new, total = allowlist.import_file(args.file)
        except (OSError, ValueError) as e:
            print(f"erro: {e}", file=sys.stderr)
            return EXIT_ERROR
        print(f"{new} confiável(is) novo(s). Lista com {total} em {allowlist.default_path()}.")
        return EXIT_CLEAN
    if args.allow_cmd == "remove":
        if allowlist.remove(args.sha256):
            print("Removido da lista de confiáveis.")
            return EXIT_CLEAN
        print("erro: esse SHA-256 não está na lista.", file=sys.stderr)
        return EXIT_ERROR
    entries = allowlist.load()
    print(f"{len(entries)} confiável(is) em {allowlist.default_path()}")
    for e in entries.values():
        print(f"  {e['sha256'][:16]}…  {e.get('path', '')}  ({', '.join(e.get('rules', []))})")
    return EXIT_CLEAN


def cmd_db_info(args) -> int:
    db_path = args.db or default_db_path()
    if not db_path.exists():
        print(f"base não encontrada: {db_path}")
        return EXIT_ERROR
    with HashDB(db_path) as db:
        print(f"{db_path}\n{db.count()} hash(es), atualizada em {db.updated_at() or '-'}")
    return EXIT_CLEAN


def cmd_rules(args) -> int:
    try:
        engine = YaraEngine(args.rules)
    except RulesError as e:
        print(f"erro: {e}", file=sys.stderr)
        return EXIT_ERROR
    rules = engine.list_rules()
    print(f"{len(rules)} regra(s) em {engine.rules_dir}:")
    for r in rules:
        print(f"  [{r.severity:>6}] {r.namespace}.{r.identifier}  {r.description}")
    return EXIT_CLEAN


def cmd_amostras(args) -> int:
    from . import amostras
    try:
        pasta, itens = amostras.gerar(args.destino, com_eicar=args.eicar, zip_=args.zip)
    except FileExistsError as e:
        print(f"erro: {e}", file=sys.stderr)
        return EXIT_ERROR
    marcar = len(amostras.esperados(itens))
    print(f"{len(itens)} arquivos em {pasta}")
    print(f"{marcar} devem ser marcados e {len(itens) - marcar} devem ficar limpos (veja GABARITO.csv).")
    if args.zip:
        print(f"zip: {Path(args.destino).resolve()}.zip")
    print(f"Teste com: hashscan scan \"{pasta}\" --no-db")
    return EXIT_CLEAN


def main(argv: list[str] | None = None) -> int:
    import multiprocessing
    multiprocessing.freeze_support()
    args = build_parser().parse_args(argv)
    commands = {"scan": cmd_scan, "update-db": cmd_update_db, "db-info": cmd_db_info,
                "rules": cmd_rules, "amostras": cmd_amostras,
                "allowlist": cmd_allowlist}
    return commands[args.command](args)


if __name__ == "__main__":
    sys.exit(main())
