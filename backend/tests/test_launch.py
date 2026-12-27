"""Exercise the Windows launcher without starting services or accessing user records."""

import unittest
from unittest.mock import Mock, patch

from backend import launch


class LauncherTests(unittest.TestCase):
    def test_empty_port_skips_http_timeout(self):
        """An available local port is a request to start, even on a slow Windows host."""
        with patch.object(launch.socket, "socket") as socket, patch.object(launch, "fetch") as fetch:
            self.assertFalse(launch.ready(launch.API))
            socket.return_value.__enter__.return_value.bind.assert_called_once_with(("127.0.0.1", 8001))
            fetch.assert_not_called()

    def test_reuse_checks_both_services(self):
        """A second launch checks each identity and the proxy without starting duplicates."""
        with patch.object(launch.socket, "socket") as socket, patch.object(launch, "fetch") as fetch, \
                patch.object(launch.subprocess, "Popen") as spawn, patch.object(launch.webbrowser, "open") as browser:
            socket.return_value.__enter__.return_value.bind.side_effect = OSError()
            ok = b'{"status":"ok","database":"ok"}'
            fetch.side_effect = [b'{"paths":{"/workflows/preview/{alert_id}":{}}}', ok,
                                 b"<title>GuardCrew AI", ok]
            self.assertEqual(launch.main(["--no-browser"]), 0)
            self.assertEqual(fetch.call_args.args, (launch.UI, "/api/health"))
            spawn.assert_not_called()
            browser.assert_not_called()

    def test_unrelated_listener_is_left_alone(self):
        """A busy port belonging to another app must not be reused or killed."""
        with patch.object(launch.socket, "socket") as socket, patch.object(launch, "fetch", return_value=b"Other"), \
                patch.object(launch.subprocess, "Popen") as spawn:
            socket.return_value.__enter__.return_value.bind.side_effect = OSError()
            with self.assertRaises(launch.StartupError):
                launch.start(launch.UI, [])
            spawn.assert_not_called()

    def test_partial_startup_failure_cleans_up(self):
        """Stop only the child started by this launcher if the next service fails."""
        child = Mock()
        child.poll.return_value = None
        with patch.object(launch.subprocess, "Popen", return_value=child) as spawn, \
                patch.object(launch, "ready", side_effect=[False, True, launch.StartupError("busy")]):
            self.assertEqual(launch.main(["--no-browser"]), 1)
            self.assertEqual(spawn.call_count, 1)
            self.assertIn("backend.main:app", spawn.call_args.args[0])
            child.terminate.assert_called_once()
            child.stdin.close.assert_called_once()
