"""Command-line interface for the synthetic security operations pipeline."""

import argparse
import json
from contextlib import closing
from pathlib import Path

from .audit import GENESIS, read_log
from .backends import APIBackend, CLIBackend, RECORDINGS, ReplayBackend
from .conform import conform
from .detect import detect
from .enrich import enrich
from .generate import generate
from .intel import load_intel
from .measure import measure
from .review import review
from .store import DEFAULT_DB, DEFAULT_LOG, ROOT, connect


def paths(parser, *, db=True, log=True):
    if db:
        parser.add_argument("--db", type=Path, default=DEFAULT_DB)
    if log:
        parser.add_argument("--log", type=Path, default=DEFAULT_LOG)


def positive(value):
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("must be positive")
    return number


def main(argv=None):
    parser = argparse.ArgumentParser(prog="python -m sae", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)

    gen = commands.add_parser("generate")
    paths(gen, log=False)
    gen.add_argument("--seed", type=int, default=1075)
    paths(commands.add_parser("detect"), log=False)

    ai = commands.add_parser("enrich")
    paths(ai)
    ai.add_argument("--backend", choices=("cli", "api", "replay"), default="replay")
    ai.add_argument("--limit", type=positive)
    ai.add_argument("--record", action="store_true")
    ai.add_argument("--recordings", type=Path, default=RECORDINGS)
    ai.add_argument("--fixtures", type=Path, help="Use labeled, hand-written responses in replay")
    ai.add_argument("--refresh-intel", action="store_true")

    analyst = commands.add_parser("review")
    paths(analyst)
    analyst.add_argument("--demo", action="store_true")
    analyst.add_argument("--event", type=int)
    analyst.add_argument("--rule")
    analyst.add_argument("--decision", choices=("approve", "override"))
    analyst.add_argument("--priority", choices=("P1", "P2", "P3", "P4"))
    analyst.add_argument("--analyst")

    verify = commands.add_parser("verify-log")
    paths(verify, db=False)
    verify.add_argument("--head", help="Expected head from an independently stored checkpoint")

    metrics = commands.add_parser("measure")
    paths(metrics)
    metrics.add_argument("--output", type=Path, default=ROOT / "results")
    check = commands.add_parser("conform")
    check.add_argument("--gateway", type=Path, default=ROOT.parent / "mcp-guardrail-gateway")
    check.add_argument("--output", type=Path, default=ROOT / "results" / "conformance.md")
    args = parser.parse_args(argv)

    if args.command == "generate":
        generate(args.db, args.seed)
        print(args.db)
    elif args.command == "detect":
        with closing(connect(args.db)) as db:
            print(json.dumps({"alerts": detect(db)}))
    elif args.command == "enrich":
        if args.backend == "replay" and args.record or args.backend != "replay" and args.fixtures:
            parser.error("Use --record with a live backend or --fixtures with replay")
        backend = (ReplayBackend(args.recordings, args.fixtures) if args.backend == "replay"
                   else CLIBackend() if args.backend == "cli" else APIBackend())
        with closing(connect(args.db, readonly=True)) as db:
            result = enrich(db, args.log, backend, load_intel(refresh=args.refresh_intel),
                            limit=args.limit, recordings=args.recordings if args.record else None)
        print(json.dumps(result, sort_keys=True))
        if args.backend != "replay" and not result["recommendations"]:
            raise SystemExit(1)
    elif args.command == "review":
        supplied = (args.event, args.rule, args.decision, args.analyst)
        if args.demo and (any(supplied) or args.priority):
            parser.error("Use --demo by itself")
        if not args.demo and (not all(supplied) or (args.priority is not None) !=
                              (args.decision == "override")):
            parser.error("Provide --event, --rule, --decision, and --analyst, plus --priority for overrides")
        with closing(connect(args.db, readonly=True)) as db:
            total = review(db, args.log, demo=args.demo, event=args.event, rule=args.rule,
                           decision=args.decision, priority=args.priority, analyst=args.analyst)
        print(json.dumps({"reviewed": total}))
    elif args.command == "verify-log":
        records = read_log(args.log, head=args.head)
        print(json.dumps({"verified": len(records), "head": records[-1]["hash"] if records else GENESIS}))
    elif args.command == "measure":
        with closing(connect(args.db, readonly=True)) as db:
            measure(db, args.log, args.output)
        print(args.output / "results.md")
    else:
        print(json.dumps(conform(args.gateway, args.output)))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError) as error:
        raise SystemExit(str(error)) from error
