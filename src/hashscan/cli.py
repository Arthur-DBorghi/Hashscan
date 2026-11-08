"""Linha de comando: hashscan scan <pasta>."""

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .db import HashDB, default_db_path
from .feeds import fetch_malwarebazaar, get_auth_key, read_hashes_file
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
    p_scan.add_argument("-q", "--quiet", action="store_true",
                        help="mostra só o resumo")
    p_scan.add_argument("--db", type=Path, help="base de hashes (padrão: ~/.hashscan/hashes.db)")
    p_scan.add_argument("--no-db", action="store_true", help="não consulta a base de hashes")
    p_scan.add_argument("--rules", type=Path, metavar="PASTA",
                        help="pasta com regras .yar/.yara (padrão: regras do hashscan)")
    p_scan.add_argument("--no-yara", action="store_true", help="não aplica regras YARA")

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

    p_info = sub.add_parser("db-info", help="mostra o tamanho e a data da base")
    p_info.add_argument("--db", type=Path)
    return parser


def cmd_scan(args) -> int:
    if not args.path.exists():
        print(f"erro: caminho não existe: {args.path}", file=sys.stderr)
        return EXIT_ERROR

    excludes = DEFAULT_EXCLUDES + tuple(args.exclude)

    def show(result):
        if not args.quiet:
            print(f"{result.sha256}  {result.path}")

    def show_flag(result):
        for f in result.findings:
            print(f"[!] {result.path}: {f['detail']}")

    db = None
    if not args.no_db:
        db_path = args.db or default_db_path()
        if db_path.exists():
            db = HashDB(db_path)
        else:
            print(f"aviso: base de hashes não encontrada ({db_path}). "
                  "Rode 'hashscan update-db'. Seguindo só com os hashes.", file=sys.stderr)

    yara = None
    if not args.no_yara:
        try:
            yara = YaraEngine(args.rules)
        except RulesError as e:
            print(f"erro: {e}", file=sys.stderr)
            if db:
                db.close()
            return EXIT_ERROR

    def on_file(result):
        show(result)
        show_flag(result)

    try:
        report = scan(args.path, excludes=excludes, max_size=args.max_size,
                      on_file=on_file, hash_db=db, yara=yara)
    finally:
        if db:
            db.close()

    if args.json:
        args.json.write_text(json.dumps(report.to_dict(), indent=2, ensure_ascii=False),
                             encoding="utf-8")

    s = report.to_dict()["summary"]
    print(f"\n{s['scanned']} arquivo(s) escaneado(s), {s['skipped']} ignorado(s), "
          f"{s['flagged']} suspeito(s).", file=sys.stderr)
    return EXIT_FLAGGED if report.flagged else EXIT_CLEAN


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
        hashes, source = fetch_malwarebazaar(args.source, key), "malwarebazaar"
    try:
        with HashDB(db_path) as db:
            new = db.add_many(hashes, source)
            total = db.count()
    except OSError as e:
        print(f"erro ao baixar/ler a lista: {e}", file=sys.stderr)
        return EXIT_ERROR
    print(f"{new} hash(es) novo(s). Base com {total} hash(es) em {db_path}.")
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


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    commands = {"scan": cmd_scan, "update-db": cmd_update_db, "db-info": cmd_db_info,
                "rules": cmd_rules}
    return commands[args.command](args)


if __name__ == "__main__":
    sys.exit(main())
