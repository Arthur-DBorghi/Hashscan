"""Linha de comando: hashscan scan <pasta>."""

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .scanner import scan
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
    return parser


def cmd_scan(args) -> int:
    if not args.path.exists():
        print(f"erro: caminho não existe: {args.path}", file=sys.stderr)
        return EXIT_ERROR

    excludes = DEFAULT_EXCLUDES + tuple(args.exclude)

    def show(result):
        if not args.quiet:
            print(f"{result.sha256}  {result.path}")

    report = scan(args.path, excludes=excludes, max_size=args.max_size, on_file=show)

    if args.json:
        args.json.write_text(json.dumps(report.to_dict(), indent=2, ensure_ascii=False),
                             encoding="utf-8")

    s = report.to_dict()["summary"]
    print(f"\n{s['scanned']} arquivo(s) escaneado(s), {s['skipped']} ignorado(s), "
          f"{s['flagged']} suspeito(s).", file=sys.stderr)
    return EXIT_FLAGGED if report.flagged else EXIT_CLEAN


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "scan":
        return cmd_scan(args)
    return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
