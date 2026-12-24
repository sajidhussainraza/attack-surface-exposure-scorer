"""CLI for Attack Surface Exposure Scorer."""
import argparse, json, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from attack_surface_exposure_scorer.core import analyze

DEMO = json.loads('[{"host": "203.0.113.10", "port": 22, "service": "ssh", "internet_facing": true}, {"host": "203.0.113.11", "port": 23, "service": "telnet", "internet_facing": true}, {"host": "203.0.113.12", "port": 3306, "service": "mysql", "internet_facing": true}, {"host": "203.0.113.13", "port": 443, "service": "https", "internet_facing": true, "eol": false}]')

def main(argv=None):
    ap = argparse.ArgumentParser(description="Attack Surface Exposure Scorer - Cyber Legends")
    ap.add_argument("input", nargs="?", help="JSON input file (see examples/sample.json)")
    ap.add_argument("--demo", action="store_true", help="run with built-in demo data")
    ap.add_argument("--output", help="write JSON report to this file")
    args = ap.parse_args(argv)
    data = DEMO if (args.demo or not args.input) else json.loads(Path(args.input).read_text(encoding="utf-8"))
    text = json.dumps(analyze(data), indent=2)
    print(text)
    if args.output:
        Path(args.output).write_text(text + "\n", encoding="utf-8")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
