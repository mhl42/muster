"""Command line entry point."""

from __future__ import annotations

import argparse
import json
import sys
import webbrowser
from pathlib import Path

from . import __version__
from .context import Context
from .model import Severity
from .page import render_html
from .report import render_text
from .scan import RULES, Options, run


def _common(p: argparse.ArgumentParser) -> None:
    p.add_argument("--home", type=Path, help="home folder to read (default: yours). With this set, muster leaves "
                                             "your shell's variables, PATH and keychain out of it")
    p.add_argument("--project", type=Path, help="also read this project's agent config (passed to shrapnel)")
    p.add_argument("--no-tools", action="store_true", help="do not call shrapnel, blackbox or subtext")
    p.add_argument("--sessions", type=int, default=5, metavar="N",
                   help="newest sessions per agent that blackbox reads (default: 5, 0 to skip)")
    p.add_argument("--check-updates", action="store_true",
                   help="ask the npm and PyPI registries for the latest version of each agent found. "
                        "This is the only time muster uses the network; it sends public package names")
    p.add_argument("--run-version", action="store_true",
                   help="run `<agent> --version` when the version is not on disk. This starts the agent's program")


def _options(args) -> Options:
    return Options(use_tools=not args.no_tools, sessions=max(0, args.sessions), check_updates=args.check_updates,
                   run_version=args.run_version)


def _context(args) -> Context:
    home = args.home.expanduser() if args.home else None
    if home is not None and not home.is_dir():
        raise SystemExit(f"muster: {home} is not a folder")
    return Context.from_env(home=home, project=args.project.expanduser().resolve() if args.project else None)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="muster",
        description="A roll call of the AI coding agents on this machine: which are installed, which hold a "
                    "credential, which version, how they are configured.",
    )
    parser.add_argument("--version", action="version", version=f"muster {__version__}")
    sub = parser.add_subparsers(dest="command")

    roll = sub.add_parser("roll", help="print the roll call (the default)")
    _common(roll)
    roll.add_argument("-v", "--verbose", action="store_true", help="show the evidence behind each row and every finding")
    roll.add_argument("--fail-on", choices=[s.value for s in Severity],
                      help="exit with status 1 if a muster finding is at or above this severity")

    rep = sub.add_parser("report", help="write the report as HTML or JSON")
    _common(rep)
    rep.add_argument("--format", choices=["html", "json"], default="html")
    rep.add_argument("-o", "--output", type=Path, help="file to write (default: standard output)")

    serve = sub.add_parser("serve", help="show the report as a local page on 127.0.0.1")
    _common(serve)
    serve.add_argument("--port", type=int, default=0, help="port to listen on (default: one the system picks)")
    serve.add_argument("--no-open", action="store_true", help="print the address and do not open a browser")

    sub.add_parser("rules", help="list muster's own rules")
    sub.add_parser("agents", help="list every agent muster looks for")

    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or (argv[0].startswith("-") and argv[0] not in ("-h", "--help", "--version")):
        argv = ["roll"] + argv
    args = parser.parse_args(argv)

    if args.command == "rules":
        for rule, text in RULES.items():
            print(f"{rule}  {text}")
        return 0
    if args.command == "agents":
        from .registry import HARNESSES
        for h in HARNESSES:
            print(f"{h.name:<24} {h.vendor:<24} {h.depth:<10} layout from {h.basis}")
        return 0

    ctx = _context(args)
    opts = _options(args)

    if args.command == "serve":
        from .server import Server
        try:
            server = Server(lambda: run(ctx, opts), args.port)
        except OSError as exc:
            raise SystemExit(f"muster: could not listen on 127.0.0.1:{args.port} ({exc.strerror or exc})")
        print(f"muster is showing the roll at\n\n  {server.url}\n\nOnly this machine can reach it. Ctrl-C stops it.",
              file=sys.stderr)
        if not args.no_open:
            try:
                webbrowser.open(server.url)
            except Exception:  # noqa: BLE001 - no browser is fine, the address is printed
                pass
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print("", file=sys.stderr)
        finally:
            server.server_close()
        return 0

    report = run(ctx, opts)
    if args.command == "report":
        text = render_html(report) if args.format == "html" else json.dumps(report.to_dict(), indent=2) + "\n"
        if args.output:
            args.output.write_text(text, encoding="utf-8")
            print(f"Wrote {args.output} ({len(report.agents)} agents, {len(report.findings)} findings)", file=sys.stderr)
        else:
            sys.stdout.write(text)
        return 0

    sys.stdout.write(render_text(report, verbose=args.verbose))
    if args.fail_on:
        threshold = Severity(args.fail_on).rank
        if any(f.severity.rank >= threshold for f in report.findings):
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
