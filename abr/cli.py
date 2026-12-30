
"""assume-breach-readiness CLI.

  python3 -m abr collect [--project-id ID ...] [--out DIR] [--no-redact]

  python3 -m abr analyze [--snapshot FILE] [-v]
"""
import argparse
import json
import os
import sys
import datetime

from .client import AtlasClient, AuthError
from .collect import collect
from .config import ConfigError, load_config


def cmd_collect(args: argparse.Namespace) -> int:
    try:
        cfg = load_config(args.credentials, args.project_id)
    except ConfigError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    client = AtlasClient(cfg)
    try:
        snap = collect(client, cfg.project_ids, cfg.org_id, redact=not args.no_redact,
                       progress=lambda m: print(f"collecting {m}", file=sys.stderr))
    except AuthError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 3

    os.makedirs(args.out, exist_ok=True)
    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    path = os.path.join(args.out, f"snapshot-{stamp}.json")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        json.dump(snap, fh, indent=2, sort_keys=True)

    meta = snap["meta"]
    cov = meta["coverage"]
    print(f"\nsnapshot written: {path}")
    print(f"scope={meta['scope']} requests={meta['requestCount']} duration={meta['durationSeconds']}s "
          f"pii_redacted={meta['piiRedacted']}")
    print(f"readable resources: {cov['readable']}")
    if cov["denied"]:
        print("not visible with this role:")
        for d in cov["denied"]:
            print(f"  - {d}")
    if cov["otherErrors"]:
        print("other errors:")
        for e in cov["otherErrors"]:
            print(f"  - {e}")
    return 0


def _latest_snapshot(directory: str):
    import glob
    files = sorted(glob.glob(os.path.join(directory, "snapshot-*.json")))
    return files[-1] if files else None


def _sibling(snapshot_path: str, kind: str, ext: str) -> str:
    """Output path next to the snapshot; never equal to the snapshot itself."""
    d, base = os.path.split(snapshot_path)
    stem = base.rsplit(".", 1)[0]
    stem = stem.replace("snapshot", kind) if "snapshot" in stem else f"{stem}-{kind}"
    return os.path.join(d, stem + ext)


SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def cmd_analyze(args: argparse.Namespace) -> int:
    from collections import Counter
    from .checks import DOMAINS, REGISTRY, run_all

    path = args.snapshot or _latest_snapshot(args.out)
    if not path or not os.path.exists(path):
        print(f"error: no snapshot found (looked in {args.out}); run `collect` first", file=sys.stderr)
        return 2
    with open(path) as fh:
        snapshot = json.load(fh)
    findings = run_all(snapshot)

    out_path = _sibling(path, "findings", ".json")
    fd = os.open(out_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        json.dump({"snapshot": os.path.basename(path), "meta": snapshot.get("meta", {}),
                   "checks": len(REGISTRY), "findings": [f.to_dict() for f in findings]}, fh, indent=2)

    print(f"snapshot: {path}")
    print(f"{len(REGISTRY)} checks -> {len(findings)} results\n")
    print(f"{'domain':44s} PASS FAIL UNKN MANUAL")
    for d, name in DOMAINS.items():
        c = Counter(f.status for f in findings if f.domain == d)
        print(f"{d}. {name:41s} {c['PASS']:4d} {c['FAIL']:4d} {c['UNKNOWN']:4d} {c['MANUAL']:6d}")
    fails = sorted((f for f in findings if f.status == "FAIL"), key=lambda f: (SEV_ORDER[f.severity], f.check_id))
    sev = Counter(f.severity for f in fails)
    print(f"\nFAIL by severity: " + ", ".join(f"{s} {sev[s]}" for s in SEV_ORDER if sev[s]))
    red = [f for f in fails if f.auto_critical]
    if red:
        print(f"auto-critical red flags: {len(red)}")
    print()
    for f in fails:
        flag = " [RED FLAG]" if f.auto_critical else ""
        print(f"  {f.severity.upper():8s} {f.check_id:4s} {f.scope}: {f.summary}{flag}")
        if args.verbose:
            for e in f.evidence:
                print(f"{'':16s}- {e}")
    unknown = [f for f in findings if f.status == "UNKNOWN"]
    if unknown:
        print("\nUNKNOWN (not visible, never counted as pass):")
        for f in unknown:
            print(f"  {f.check_id:4s} {f.scope}: {f.summary}")
    print(f"\nfindings written: {out_path}")
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    from .checks import run_all
    from .checks.base import Context
    from .report.html import render
    from .scoring import score

    path = args.snapshot or _latest_snapshot(args.out)
    if not path or not os.path.exists(path):
        print(f"error: no snapshot found (looked in {args.out}); run `collect` first", file=sys.stderr)
        return 2
    with open(path) as fh:
        snapshot = json.load(fh)
    findings = run_all(snapshot)
    ctx = Context(snapshot)
    meta = snapshot.get("meta", {})
    if args.font_dir:
        if meta.get("sampleNote"):
            print("error: refusing to embed licensed font files into a public sample report", file=sys.stderr)
            return 2
        if not os.path.isdir(args.font_dir):
            print(f"error: --font-dir {args.font_dir} is not a directory", file=sys.stderr)
            return 2
        from .report.fonts import embed_font_dir
        _, used = embed_font_dir(args.font_dir)
        print("embedded fonts: " + (", ".join(used) if used else "none recognised (expected Euclid Circular A, "
                                    "MongoDB Value Serif or Source Code Pro files)"))
    html = render(findings, meta, title=args.title, org_name=ctx.org_name,
                  projects=[p.name for p in ctx.projects], sample_note=meta.get("sampleNote", ""),
                  brand=args.brand, web_fonts=not args.no_web_fonts, font_dir=args.font_dir)
    out_path = args.html or _sibling(path, "report", ".html")
    os.makedirs(os.path.dirname(out_path) or ".", exist_ok=True)
    mode = 0o644 if meta.get("sampleNote") else 0o600  # real reports stay owner-only
    fd = os.open(out_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w") as fh:
        fh.write(html)
    ov = score(findings)["overall"]
    print(f"overall: Level {ov['level']} ({ov['label']}), {ov['redFlags']} red flag(s), {ov['fails']} failure(s)")
    print(f"report written: {out_path}")
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="abr", description="Atlas assume-breach readiness scanner (read-only)")
    parser.add_argument("--credentials", help="env file (default ~/.config/assume-breach-readiness/credentials.env)")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("collect", help="collect a configuration snapshot")
    p.add_argument("--project-id", action="append", help="project to scan (repeatable); overrides ATLAS_PROJECT_ID")
    p.add_argument("--out", default="out", help="output directory (default ./out)")
    p.add_argument("--no-redact", action="store_true", help="keep emails/names instead of hashing them")
    p.set_defaults(func=cmd_collect)

    a = sub.add_parser("analyze", help="run checks against a snapshot")
    a.add_argument("--snapshot", help="snapshot file (default: latest in --out)")
    a.add_argument("--out", default="out", help="directory holding snapshots (default ./out)")
    a.add_argument("-v", "--verbose", action="store_true", help="print evidence for each failure")
    a.set_defaults(func=cmd_analyze)

    r = sub.add_parser("report", help="render an HTML report from a snapshot")
    r.add_argument("--snapshot", help="snapshot file (default: latest in --out)")
    r.add_argument("--out", default="out", help="directory holding snapshots (default ./out)")
    r.add_argument("--html", help="output file (default: report-<time>.html next to the snapshot)")
    r.add_argument("--title", default="Assume-Breach Readiness Report")
    r.add_argument("--brand", choices=["default", "mongodb"], default="default",
                   help="mongodb = MongoDB brand colors plus Euclid Circular A / MongoDB Value Serif / Source Code Pro "
                        "when installed, free look-alikes otherwise")
    r.add_argument("--no-web-fonts", action="store_true",
                   help="do not load fallback fonts from Google Fonts (fully offline report)")
    r.add_argument("--font-dir", help="embed licensed brand font files from this directory (private reports only)")
    r.set_defaults(func=cmd_report)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
