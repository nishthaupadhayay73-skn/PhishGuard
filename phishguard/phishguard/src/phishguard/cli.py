"""Command-line interface: phishguard url|email|samples|serve."""
from __future__ import annotations

import argparse
import sys

from phishguard import __version__
from phishguard.analyzer import analyze
from phishguard.config import load_settings
from phishguard.report import to_json, to_text, write_report
from phishguard.samples import load_samples
from phishguard.validation import ValidationError, read_eml_file


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="phishguard", description="Defence-only phishing checker. Never opens links.")
    p.add_argument("--version", action="version", version=f"phishguard {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    def common(sp):
        sp.add_argument("--json", action="store_true", help="print JSON instead of text")
        sp.add_argument("--out", metavar="FILE", help="save a report (.txt or .json)")
        sp.add_argument("--force", action="store_true", help="replace the report file if it exists")

    u = sub.add_parser("url", help="analyse one URL")
    u.add_argument("url")
    common(u)
    e = sub.add_parser("email", help="analyse an email (.eml file or pasted text)")
    g = e.add_mutually_exclusive_group(required=True)
    g.add_argument("--file", metavar="EML", help="path to a saved .eml file")
    g.add_argument("--text", help="raw email text")
    common(e)
    sub.add_parser("samples", help="analyse every bundled safe sample")
    s = sub.add_parser("serve", help="start the web interface")
    s.add_argument("--host")
    s.add_argument("--port", type=int)
    return p


def _emit(result, args) -> None:
    print(to_json(result) if args.json else to_text(result), end="" if not args.json else "\n")
    if args.out:
        path = write_report(result, args.out, overwrite=args.force)
        print(f"Report saved to {path}", file=sys.stderr)


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    settings = load_settings()
    try:
        if args.command == "url":
            _emit(analyze("url", args.url), args)
        elif args.command == "email":
            raw = read_eml_file(args.file) if args.file else args.text
            _emit(analyze("email", raw, settings.max_input_chars), args)
        elif args.command == "samples":
            for s in load_samples(settings.samples_dir):
                r = analyze(s["kind"], s["content"], settings.max_input_chars)
                print(f"{r.level:<6} {r.score:>3}  {s['kind']:<5} {s['label'][:40]}")
        elif args.command == "serve":
            from phishguard.webapp import serve
            serve(settings, host=args.host, port=args.port)
    except ValidationError as exc:
        print(f"Input problem: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 0
    except OSError as exc:  # e.g. port in use, file permission
        print(f"System problem: {exc.strerror or 'could not complete the request'}", file=sys.stderr)
        return 1
    return 0
