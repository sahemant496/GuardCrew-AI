"""GuardCrew AI | Offline Identity Agent. Only reads local, simulated events."""
import argparse
import json
from datetime import datetime
from pathlib import Path

# Preserve the original public imports for existing scripts and tests.
from backend.agents.identity_agent import CASES, investigate, investigate_alert, load_case
from backend.models.schemas import parse_time
from backend.services.risk_engine import POINTS

__all__ = ["CASES", "POINTS", "investigate", "investigate_alert", "load_case", "main", "timestamp"]


def timestamp(event: dict) -> datetime:
    """Support scripts that pass the original event dictionary for time parsing."""
    return parse_time(event["time"])


def main() -> None:
    """Print short summaries or a JSON list for one case or all local examples."""
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group()
    source.add_argument("case", nargs="?", help="One JSON file. Default runs all sample cases.")
    source.add_argument("--alert-id", help="Successful login ID in the local simulated events.")
    parser.add_argument("--json", action="store_true", help="Print complete evidence reports.")
    args = parser.parse_args()
    try:
        if args.alert_id is not None:
            names = [args.alert_id]
            reports = [investigate_alert(args.alert_id)]
        else:
            paths = [Path(args.case)] if args.case else sorted(CASES.glob("*.json"))
            if not paths:
                parser.error("No case files found. Extract the whole ZIP first.")
            names = [path.name for path in paths]
            reports = [investigate(load_case(path)) for path in paths]
    except (OSError, ValueError, LookupError, TypeError, AttributeError) as error:
        parser.error(f"Check your case or alert ID. {error}")
    if args.json:
        print(json.dumps(reports, indent=2))
        return
    for name, report in zip(names, reports):
        print(f"\n{name} | {report['priority']} | {report['score']}/100")
        for item in report["findings"]:
            print(f"  +{item['points']}  {item['reason']}")
        for gap in report["gaps"]:
            print(f"  Gap: {gap}")
        print("  Next:", report["next_step"])


if __name__ == "__main__":
    main()
