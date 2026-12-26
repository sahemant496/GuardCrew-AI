import unittest
from identity_agent import CASES, investigate, load_case


def sample(name="suspicious"):
    return load_case(CASES / (name + ".json"))


class IdentityTests(unittest.TestCase):
    def test_examples(self):
        for name, score, priority in [("normal", 0, "LOW"), ("retries", 25, "MEDIUM"),
                                     ("suspicious", 100, "HIGH"),
                                     ("first_login", 0, "INSUFFICIENT_HISTORY")]:
            with self.subTest(name=name):
                report = investigate(sample(name))
                self.assertEqual((report["score"], report["priority"]), (score, priority))
                self.assertEqual(report["actions_taken"], [])

    def test_other_account(self):
        case = sample("retries")
        case["events"][-1]["user"] = "another-user"
        self.assertEqual(investigate(case)["recent_failures"], 4)
        self.assertEqual(investigate(case)["score"], 0)

    def test_other_session(self):
        case = sample()
        case["events"][-1]["session"] = "other-session"
        self.assertEqual(investigate(case)["score"], 80)

    def test_old_failure(self):
        case = sample("retries")
        case["events"][-1]["time"] = "2026-12-26T09:49:59+05:30"
        self.assertEqual(investigate(case)["recent_failures"], 4)

    def test_late_change(self):
        case = sample()
        case["events"][-1]["time"] = "2026-12-26T10:15:01+05:30"
        self.assertEqual(investigate(case)["score"], 80)

    def test_future_history(self):
        case = sample("normal")
        case["events"][0]["time"] = "2026-12-27T10:00:00+05:30"
        self.assertEqual(investigate(case)["history_count"], 2)

    def test_exercise(self):
        case = sample()
        case["login"]["country"] = "IN"
        case["login"]["device"] = "laptop-01"
        report = investigate(case)
        self.assertEqual((report["score"], report["priority"]), (45, "MEDIUM"))

    def test_duplicate(self):
        case = sample()
        case["events"].append(case["events"][-1])
        with self.assertRaises(ValueError):
            investigate(case)


if __name__ == "__main__":
    unittest.main()
