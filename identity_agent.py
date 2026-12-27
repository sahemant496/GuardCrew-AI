"""GuardCrew AI | Offline Identity Agent. Review local sign-ins."""
import argparse
import json
from datetime import datetime
from pathlib import Path

# Preserve the original public imports for existing scripts and tests.
from backend.agents.identity_agent import CASES, investigate, investigate_alert, load_case
from backend.services.event_store import list_alerts
from backend.models.schemas import parse_time
from backend.services.risk_engine import POINTS

__all__ = ["CASES", "POINTS", "investigate", "investigate_alert", "load_case", "main", "timestamp"]


def timestamp(event: dict) -> datetime:
    """Support scripts that pass the original event dictionary for time parsing."""
    return parse_time(event["time"])


def main() -> None:
    """Print short summaries or a JSON list for one case or the latest imported sign-in."""
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group()
    source.add_argument("case", nargs="?", help="One JSON file. Default reviews the latest imported sign-in.")
    source.add_argument("--alert-id", help="Successful login ID in the local Windows import.")
    parser.add_argument("--json", action="store_true", help="Print complete evidence reports.")
    args = parser.parse_args()
    try:
        if args.alert_id is not None:
            names = [args.alert_id]
            reports = [investigate_alert(args.alert_id)]
        elif args.case:
            names = [Path(args.case).name]
            reports = [investigate(load_case(args.case))]
        else:
            alerts = list_alerts()
            if not alerts:
                print("[]" if args.json else "No imported sign-ins. Run python -m backend.import_windows.")
                return
            names = [alerts[0].alert_id]
            reports = [investigate_alert(names[0])]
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
