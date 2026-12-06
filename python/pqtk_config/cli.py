"""The command line of the config generator."""

from __future__ import annotations

import argparse
import dataclasses
import datetime
import json
import sys

from pqtk_config import __version__, core, data, detect, matrix, names, ssh_client

EXIT_OK = 0
EXIT_REFUSED = 1
EXIT_USAGE = 64


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:  # type: ignore[override]
        self.print_usage(sys.stderr)
        self.exit(EXIT_USAGE, f"{self.prog}: {message}\n")


def _parser() -> argparse.ArgumentParser:
    parser = _Parser(prog=names.TOOL, description="Make a post-quantum TLS config fragment.")
    parser.add_argument("--version", action="version", version=f"{names.TOOL} {__version__}")
    commands = parser.add_subparsers(dest="command", required=True, parser_class=_Parser)

    gen = commands.add_parser("generate", help="print the TLS fragment for one server")
    gen.add_argument("--server", required=True)
    gen.add_argument("--server-version", required=True)
    gen.add_argument("--tls-lib", required=True)
    gen.add_argument("--tls-lib-version", required=True)
    gen.add_argument(
        "--profile",
        default="pq-required",
        help="pq-required (the default), compat, or cnsa. compat permits classical clients.",
    )
    gen.add_argument("--format", choices=["fragment", "full", "json"], default="fragment")
    gen.add_argument(
        "--full", action="store_true", help="with --format json: a full config (Envoy, Traefik)"
    )
    gen.add_argument(
        "--fallback-groups",
        metavar="LIST",
        help="replace the classical fallback list; groups with ':'; empty removes it",
    )
    gen.add_argument("--cert", default="/certs/tls.crt", help="for the full format")
    gen.add_argument("--key", default="/certs/tls.key", help="for the full format")
    gen.add_argument("--backend", default="127.0.0.1:8080", help="for the full format: host:port")
    gen.add_argument("--today", help=argparse.SUPPRESS)  # a fixed date, for tests

    det = commands.add_parser("detect", help="read the versions of this host or a remote host")
    det.add_argument("--ssh", metavar="HOST", help="read a remote host through the ssh client")
    det.add_argument("--ssh-config", metavar="FILE", help="the ssh configuration file (ssh -F)")
    det.add_argument("--format", choices=["text", "json"], default="text")

    ssh = commands.add_parser(
        "ssh-client", help="print the ssh_config fragment for the ssh command of this host"
    )
    ssh.add_argument(
        "--profile",
        default="pq-required",
        help="pq-required (the default) or compat. compat keeps the classical key exchange.",
    )

    exp = commands.add_parser("explain", help="describe a group")
    exp.add_argument("group")

    mat = commands.add_parser("matrix", help="print the support matrix")
    mat.add_argument("--format", choices=["text", "json", "html"], default="text")
    return parser


def _generate(args: argparse.Namespace) -> int:
    fallback = None
    if args.fallback_groups is not None:
        fallback = [group for group in args.fallback_groups.split(":") if group]
    today = datetime.date.fromisoformat(args.today) if args.today else None
    full = args.format == "full" or args.full
    try:
        fragment = core.generate(
            args.server,
            args.server_version,
            args.tls_lib,
            args.tls_lib_version,
            args.profile,
            fallback=fallback,
            fmt="full" if full else "fragment",
            cert=args.cert,
            key=args.key,
            backend=args.backend,
            today=today,
        )
    except core.Refusal as refusal:
        if args.format == "json":
            print(json.dumps({"schema": 1, "refused": True, "reason": str(refusal)}, indent=2))
        print(f"{names.TOOL}: refused: {refusal}", file=sys.stderr)
        return EXIT_REFUSED
    if args.format == "json":
        document = {"schema": 1, "refused": False, **dataclasses.asdict(fragment)}
        print(json.dumps(document, indent=2))
        return EXIT_OK
    print(fragment.text, end="")
    # Warnings and the verify command go to stderr, so stdout is the config alone.
    for warning in fragment.warnings:
        print(f"{names.TOOL}: warning: {warning}", file=sys.stderr)
    print(f"{names.TOOL}: verify the result: {fragment.verify_command}", file=sys.stderr)
    return EXIT_OK


def _detect(args: argparse.Namespace) -> int:
    if args.ssh_config and not args.ssh:
        print(f"{names.TOOL}: --ssh-config goes with --ssh", file=sys.stderr)
        return EXIT_USAGE
    try:
        runner = detect.ssh_runner(args.ssh, args.ssh_config) if args.ssh else detect.local_runner
    except detect.DetectError as error:
        print(f"{names.TOOL}: {error}", file=sys.stderr)
        return EXIT_USAGE
    found = detect.detect(runner)
    if args.format == "json":
        print(
            json.dumps({"schema": 1, "servers": [dataclasses.asdict(f) for f in found]}, indent=2)
        )
        return EXIT_OK if found else EXIT_REFUSED
    if not found:
        where = args.ssh or "this host"
        print(
            f"{names.TOOL}: found no nginx, HAProxy, Caddy, or Apache httpd on {where}",
            file=sys.stderr,
        )
        return EXIT_REFUSED
    for item in found:
        print(f"{item.server} {item.server_version}, {item.tls_lib} {item.tls_lib_version}")
        if item.note:
            print(f"  note: {item.note}")
        print(f"  {item.generate_command(names.TOOL)}")
    return EXIT_OK


def _ssh_client(args: argparse.Namespace) -> int:
    try:
        made = ssh_client.for_this_host(args.profile)
    except ssh_client.SshClientError as error:
        print(f"{names.TOOL}: {error}", file=sys.stderr)
        return EXIT_REFUSED
    print(made.text, end="")
    # stdout is the fragment alone, as for `generate`.
    for warning in made.warnings:
        print(f"{names.TOOL}: warning: {warning}", file=sys.stderr)
    print(
        f"{names.TOOL}: put the fragment at the top of ~/.ssh/config. "
        "Then check one server: ssh -v HOST true 2>&1 | grep 'kex: algorithm'",
        file=sys.stderr,
    )
    return EXIT_OK


def _explain(args: argparse.Namespace) -> int:
    support = data.load()
    wanted = args.group.lower()
    for name, group_class in support.group_class.items():
        if name.lower() == wanted:
            print(f"{name}: {group_class}")
            print(support.explain.get(name, "No more text for this group."))
            users = [p.name for p in support.profiles.values() if any(name in t for t in p.tiers)]
            print(f"Profiles: {', '.join(users) if users else 'none'}")
            return EXIT_OK
    print(f"{names.TOOL}: unknown group: {args.group}", file=sys.stderr)
    return EXIT_REFUSED


def _matrix(args: argparse.Namespace) -> int:
    support = data.load()
    if args.format == "json":
        print(
            json.dumps(
                {"schema": 1, "data_date": support.data_date, "servers": matrix.rows(support)},
                indent=2,
            )
        )
    elif args.format == "html":
        print(matrix.page(support), end="")
    else:
        print(matrix.text(support), end="")
    return EXIT_OK


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    handlers = {
        "generate": _generate,
        "detect": _detect,
        "explain": _explain,
        "matrix": _matrix,
        "ssh-client": _ssh_client,
    }
    try:
        return handlers[args.command](args)
    except data.DataError as error:
        print(f"{names.TOOL}: {error}", file=sys.stderr)
        return EXIT_USAGE


if __name__ == "__main__":
    sys.exit(main())
