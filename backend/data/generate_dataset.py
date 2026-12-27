"""Rebuild local simulated evidence without reading test labels or agent scores."""

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from random import Random

from backend.services.event_store import case_for

OUTPUT = Path(__file__).resolve().parents[1] / "tests/fixtures/synthetic"
SEED = 20261226
HANDLES = (
    "amberkite", "birchfinch", "cobaltfern", "dawnquill", "echomoss",
    "frostlark", "goldreed", "hazelcomet", "indigobrook", "jadeotter",
    "kelpfox", "lilacwren", "mistcedar", "novapine", "opalwing",
    "pearlrook", "quartzbee", "rustwillow", "silverleaf", "tealorbit",
)

# Country, city and UTC offset in minutes for December. Each city gets a
# separate pool of fictional addresses. No network or geolocation lookup runs.
LOCATIONS = (
    ("IN", "Pune", 330), ("SG", "Singapore", 480), ("DE", "Berlin", 60),
    ("CA", "Toronto", -300), ("JP", "Tokyo", 540), ("FR", "Paris", 60),
    ("GB", "London", 0), ("AU", "Brisbane", 600),
)
PREFIXES = ("192.0.2", "198.51.100", "203.0.113")
COMPUTERS = (("Windows 11", "Edge"), ("macOS", "Safari"), ("Ubuntu", "Firefox"))
PHONES = (("Android", "Chrome"), ("iOS", "Safari"))


def generate() -> tuple[list[dict], list[dict], list[dict]]:
    """Build 28 days of sign-ins and retain six successful logins for replay."""
    rng = Random(SEED)
    users, events, targets = [], [], []
    for index, handle in enumerate(HANDLES):
        user = {"user": f"usr-{index + 1:03}", "username": f"sim.{handle}"}
        users.append(user)
        home = index % len(LOCATIONS)
        devices = [rng.choice(COMPUTERS), rng.choice(PHONES), ("Windows 11", "Chrome")]

        for day in range(1, 29):
            # The last day contains the six controlled examples. Earlier days
            # establish a familiar desktop, occasional phone use and isolated retries.
            selected = day == 28 and index in (0, 3, 6, 9, 12, 15)
            location = home
            device = 0 if day == 1 or selected or rng.random() < 0.8 else 1
            retries = 0 if selected else int(rng.random() < 0.08)
            if selected:
                if index == 3:
                    location = 4  # Toronto history, now Tokyo.
                elif index == 6:
                    retries = 6
                elif index == 9:
                    device = 2
                elif index == 15:
                    location = 1  # Brisbane history, now Singapore.

            country, city, minutes = LOCATIONS[location]
            offset = timezone(timedelta(minutes=minutes))
            when = datetime(2026, 12, day, rng.randrange(8, 17), rng.randrange(60),
                            rng.randrange(60), tzinfo=offset)
            prefix = PREFIXES[location % len(PREFIXES)]
            host = 1 + 80 * (location // len(PREFIXES)) + rng.randrange(80)
            os_name, browser = devices[device]
            context = {
                **user,
                "ip_address": f"{prefix}.{host}",
                "country": country,
                "city": city,
                "device": f"dev-{index * 3 + device + 1:04}",
                "operating_system": os_name,
                "browser": browser,
                "session": f"session-{index * 28 + day:04}",
            }

            for attempt in range(retries, 0, -1):
                events.append({
                    **context,
                    "id": f"evt-{len(events) + 1:05}",
                    "time": (when - timedelta(minutes=attempt)).isoformat(),
                    "type": "login_failure",
                    "login_status": "failure",
                    "mfa_status": "not_reached",
                    "account_activity": "sign_in_denied",
                })
            login = {
                **context,
                "id": f"evt-{len(events) + 1:05}",
                "time": when.isoformat(),
                "type": "login_success",
                "login_status": "success",
                "mfa_status": "passed",
                "account_activity": rng.choice(("open_dashboard", "view_profile", "read_messages")),
            }
            events.append(login)
            if selected:
                targets.append(login)
                if index == 12:
                    # A configuration event is separate from the original login.
                    events.append({
                        **context,
                        "id": f"evt-{len(events) + 1:05}",
                        "time": (when + timedelta(minutes=4)).isoformat(),
                        "type": "mfa_method_added",
                        "login_status": "not_applicable",
                        "mfa_status": "method_added",
                        "account_activity": "add_authenticator",
                    })

    events.sort(key=lambda event: datetime.fromisoformat(event["time"]))
    return users, events, targets


def write_json(path: Path, value: list | dict) -> None:
    """Use the same UTF-8 encoding and line endings across platforms."""
    path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8", newline="\n")


def write_dataset(folder: Path) -> None:
    """Save the event stream and standalone cases using neutral filenames."""
    users, events, targets = generate()
    cases = folder / "cases"
    cases.mkdir(parents=True, exist_ok=True)
    write_json(folder / "users.json", users)
    write_json(folder / "events.json", events)
    for login in targets:
        write_json(cases / f"{login['id']}.json", case_for(login, events))


if __name__ == "__main__":
    write_dataset(OUTPUT)
