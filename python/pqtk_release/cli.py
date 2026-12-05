"""The command line of the release tools. The workflows call it."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from pqtk_release import core


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="pqtk_release", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    plan = sub.add_parser("plan", help="print what an image run builds, as JSON")
    plan.add_argument("--ref", required=True)
    plan.add_argument("--event", required=True)
    plan.add_argument("--owner", required=True)
    plan.add_argument("--dockerhub", required=True)
    plan.add_argument("--proxy", default="")
    plan.add_argument("--n", default="")

    tag = sub.add_parser("image-tag", help="print the release tag of a built image")
    tag.add_argument("--image", required=True, help="a local image reference")
    tag.add_argument("--proxy", required=True)
    tag.add_argument("--n", required=True)
    tag.add_argument("--suffix", default="", help="'fips' for the FIPS variant")

    component = sub.add_parser("component", help="check a component tag; print kind, name, version")
    component.add_argument("--ref", required=True)

    sums = sub.add_parser("sha256sums", help="print the SHA256SUMS text of files")
    sums.add_argument("files", nargs="+", type=Path)

    notes = sub.add_parser("image-notes", help="print the release notes of one image")
    for name in ("image", "tag", "digest", "ghcr", "dockerhub", "repository", "ref"):
        notes.add_argument(f"--{name}", required=True)
    notes.add_argument("--test-result", required=True)

    formula = sub.add_parser("formula", help="print the Homebrew formula of a binary")
    formula.add_argument("--name", required=True)
    formula.add_argument("--version", required=True)
    formula.add_argument("--homepage", required=True)
    formula.add_argument("--base-url", required=True, help="the download URL of the release")
    formula.add_argument("--sums", required=True, type=Path, help="the SHA256SUMS file")
    return parser


def _formula(args: argparse.Namespace) -> str:
    sums = {}
    for line in args.sums.read_text().splitlines():
        digest, _, name = line.partition("  ")
        sums[name] = digest
    assets = {}
    for target in core.TARGETS:
        archive = f"{args.name}-{args.version}-{target}.tar.gz"
        if archive not in sums:
            raise core.ReleaseError(f"{args.sums}: no checksum for {archive}")
        assets[target] = (f"{args.base_url.rstrip('/')}/{archive}", sums[archive])
    return core.formula(args.name, args.version, args.homepage, assets)


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.command == "plan":
            out = json.dumps(
                core.plan(args.ref, args.event, args.owner, args.dockerhub, args.proxy, args.n)
            )
        elif args.command == "image-tag":
            versions = core.image_versions(args.proxy, core.docker_runner(args.image))
            out = core.image_tag(versions, args.n, args.suffix)
        elif args.command == "component":
            release = core.parse_ref(args.ref)
            if release.kind == "image":
                raise core.ReleaseError(f"{args.ref}: not a component tag")
            core.check_version(release)
            out = f"{release.kind} {release.name} {release.version}"
        elif args.command == "sha256sums":
            out = core.sha256sums(args.files).rstrip("\n")
        elif args.command == "image-notes":
            out = core.image_notes(
                image=args.image, tag=args.tag, digest=args.digest, ghcr=args.ghcr,
                dockerhub=args.dockerhub, repository=args.repository, ref=args.ref,
                test_result=args.test_result,
            )  # fmt: skip
        else:
            out = _formula(args)
    except (core.ReleaseError, OSError) as error:
        print(f"pqtk_release: {error}", file=sys.stderr)
        return 1
    print(out)
    return 0
