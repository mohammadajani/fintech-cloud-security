import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from analyze import analyze, summarize
from handlers import alerts, transactions


def event(group, token_use="access"):
    return {"requestContext": {"authorizer": {"jwt": {"claims": {
        "token_use": token_use,
        "cognito:groups": group,
    }}}}}


def failures(minutes):
    start = datetime(2026, 12, 1, tzinfo=timezone.utc)
    return [
        {"timestamp": (start + timedelta(minutes=minute)).isoformat(),
         "source_ip": "192.0.2.10", "event_type": "login", "outcome": "failure"}
        for minute in minutes
    ]


class SecurityChecks(unittest.TestCase):
    def test_fixture_has_one_alert(self):
        summary = summarize()
        self.assertEqual(summary["events_reviewed"], 7)
        self.assertEqual([a["source_ip"] for a in summary["alerts"]], ["192.0.2.10"])

    def test_isolated_failure(self):
        self.assertEqual(analyze(failures([0])), [])

    def test_failures_outside_window(self):
        self.assertEqual(analyze(failures([0, 2, 4, 6, 8])), [])

    def test_five_minute_boundary_and_unsorted_input(self):
        result = analyze(failures([5, 0, 1, 4, 3]))
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["failed_logins"], 5)

    @patch("handlers.read_transactions")
    def test_analyst_denied_before_storage_access(self, read):
        self.assertEqual(transactions(event("[SecurityAnalyst]"), None)["statusCode"], 403)
        read.assert_not_called()

    @patch("handlers.read_transactions", return_value=[])
    def test_reader_allowed(self, read):
        self.assertEqual(transactions(event('["TransactionReader"]'), None)["statusCode"], 200)
        read.assert_called_once()

    def test_id_token_denied(self):
        self.assertEqual(alerts(event("[SecurityAnalyst]", "id"), None)["statusCode"], 403)

    def test_missing_verified_claims_denied(self):
        self.assertEqual(alerts({}, None)["statusCode"], 403)

    def test_alerts_role(self):
        self.assertEqual(alerts(event(["SecurityAnalyst"]), None)["statusCode"], 200)
        self.assertEqual(alerts(event(["TransactionReader"]), None)["statusCode"], 403)
