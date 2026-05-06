import argparse
import json
import sys
from dataclasses import asdict
from datetime import datetime

from . import __version__, archive, redact
from .archive import FaultError
from .capture import DNS_DEFAULT, TCP_DEFAULT, check_host, collect
from .compare import compare, format_lines
from .report import report
from .watch import watch


def tcp_target(value):
    host, colon, port = value.rpartition(":")
    if not colon or not port.isdigit() or not 0 < int(port) < 65536:
        raise argparse.ArgumentTypeError(f"expected HOST:PORT, got {value!r}")
    return host_name(host.strip("[]")), int(port)


def host_name(value):
    try:
        return check_host(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError(str(error))


def positive(value):
    if not value.isdigit() or int(value) < 1:
        raise argparse.ArgumentTypeError(f"expected a whole number above 0, got {value!r}")
    return int(value)


def parser():
    top = argparse.ArgumentParser(prog="fault", description="Capture and compare Windows network state.")
    top.add_argument("--version", action="version", version=f"fault {__version__}")
    commands = top.add_subparsers(dest="command", required=True)

    cap = commands.add_parser("capture", help="record network state to a .fault file")
    cap.add_argument("-o", "--output", help="file to write (default: capture-TIME.fault)")
    cap.add_argument("--dns", action="append", type=host_name, metavar="HOST", help="name to resolve (default: example.com)")
    cap.add_argument("--tcp", action="append", type=tcp_target, metavar="HOST:PORT", help="port to test (default: 8.8.8.8:443)")
    cap.add_argument("--trace", type=host_name, metavar="HOST", help="trace the route to HOST")
    cap.add_argument("--no-probes", action="store_true", help="send no test traffic")
    cap.add_argument("--no-redact", action="store_true", help="store real addresses and names")

    monitor = commands.add_parser("watch", help="log when the connection drops and comes back")
    monitor.add_argument("--interval", type=positive, default=5, metavar="SECONDS")
    monitor.add_argument("--for", dest="minutes", type=positive, metavar="MINUTES", help="stop by itself (default: Ctrl+C)")

    for name, help_text, files in (
        ("compare", "show what changed between two captures", ("old", "new")),
        ("report", "summarize a capture for a ticket", ("file",)),
        ("inspect", "show everything a capture contains", ("file",)),
    ):
        command = commands.add_parser(name, help=help_text)
        for file in files:
            command.add_argument(file)
        command.add_argument("--no-redact", action="store_true", help="do not redact an unredacted file")
        if name != "report":
            command.add_argument("--json", action="store_true")
    return top


def load(path, args):
    capture = archive.read(path)
    if not capture.manifest.get("redacted") and not args.no_redact:
        capture = redact.redact(capture, redact.load_key())
    return capture


def run_capture(args):
    if args.no_probes and (args.dns or args.tcp or args.trace):
        raise FaultError("--no-probes cannot be combined with --dns, --tcp or --trace")
    key = None if args.no_redact else redact.load_key()
    capture = collect(
        args.dns or DNS_DEFAULT,
        args.tcp or TCP_DEFAULT,
        trace_host=args.trace,
        probes=not args.no_probes,
    )
    if key:
        capture = redact.redact(capture, key)
    path = args.output or f"capture-{datetime.now():%Y%m%d-%H%M%S}.fault"
    archive.write(path, capture)
    print(f"wrote: {path}")
    failed = [name for name, section in capture.sections.items() if "error" in section]
    for name in failed:
        print(f"fault: warning: could not collect {name}: {capture.sections[name]['error']}", file=sys.stderr)
    return 2 if failed else 0


def run_compare(args):
    old, new = load(args.old, args), load(args.new, args)
    ids = [c.manifest.get("key_id") for c in (old, new)]
    if all(ids) and ids[0] != ids[1]:
        print("fault: warning: captures use different redaction keys; names and addresses will not match", file=sys.stderr)
    changes, skipped = compare(old, new)
    if args.json:
        print(json.dumps({"changes": changes, "skipped": skipped}, indent=1))
    else:
        for line in format_lines(changes, skipped):
            print(line)
    if changes:
        return 1
    return 2 if skipped else 0


def run(args):
    if args.command == "capture":
        return run_capture(args)
    if args.command == "watch":
        # Flushed per line so a redirected log is current if the machine dies.
        drops = watch(
            lambda line: print(line, flush=True),
            interval=args.interval,
            duration=args.minutes and args.minutes * 60,
        )
        return 1 if drops else 0
    if args.command == "compare":
        return run_compare(args)
    capture = load(args.file, args)
    if args.command == "report":
        print(report(capture))
    elif args.json:
        print(json.dumps(asdict(capture), indent=1))
    else:
        for key, value in capture.manifest.items():
            print(f"{key}: {value}")
        for name, section in capture.sections.items():
            print(f"\n[{name}]")
            if "error" in section:
                print(f"error: {section['error']}")
            for record in section.get("data", []):
                print("  ".join(f"{k}={v}" for k, v in record.items()))
    return 0


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(errors="replace")
    args = parser().parse_args(argv)
    try:
        return run(args)
    except FaultError as error:
        print(f"fault: error: {error}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130
