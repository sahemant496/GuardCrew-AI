"""Backend regression and API tests."""

from pathlib import Path

FIXTURES = Path(__file__).parent / "fixtures"
EVENTS = FIXTURES / "synthetic/events.json"
SAMPLE = FIXTURES / "mock_logs.json"
