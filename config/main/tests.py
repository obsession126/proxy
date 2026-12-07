import json
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import patch

from django.test import SimpleTestCase
from django.urls import reverse
from redis.exceptions import RedisError

from . import views
from .anomaly_detector import (
    FEATURE_COUNT,
    MIN_BASELINE_WINDOWS,
    score_isolation_forest,
    train_isolation_forest,
)


class LiveProxyDashboardTests(SimpleTestCase):
    def setUp(self):
        baseline_patch = patch("main.views._baseline_state", return_value=({}, 0))
        baseline_patch.start()
        self.addCleanup(baseline_patch.stop)

    def test_dashboard_starts_empty_without_static_metrics(self):
        response = self.client.get("/")
        content = response.content.decode()

        self.assertEqual(response.status_code, 200)
        self.assertIn("csrftoken", response.cookies)
        self.assertContains(response, "0 подій")
        self.assertContains(response, "Очікування трафіку з проксі")
        self.assertContains(response, "Isolation Forest")
        self.assertContains(response, "XGBoost")
        self.assertEqual(reverse("live_profile"), "/api/live-profile/")
        self.assertNotContains(response, "94.2%")
        self.assertNotContains(response, "Monte Carlo")
        self.assertNotContains(response, "CO₂")
        self.assertNotContains(response, "CO2")
        self.assertNotContains(response, "еколог")

    @patch("main.views.redis_client.xrevrange")
    def test_live_profile_calculates_only_from_proxy_stream_records(self, xrevrange):
        now = datetime.now(timezone.utc)
        rows = []
        for event_id, seconds_ago, method, host, uri in (
            ("3-0", 0, "GET", "bank.example", "/account"),
            ("2-0", 1, "POST", "pay.example", "/transfer"),
            ("1-0", 2, "GET", "bank.example", "/account"),
        ):
            rows.append((event_id, {
                "timestamp": (now - timedelta(seconds=seconds_ago)).isoformat(),
                "method": method,
                "uri": uri,
                "host": host,
                "content_length": "12",
                "duration_ms": "4",
                "status": "200",
                "user_agent": "TestBrowser/1",
                "accept_language": "uk",
            }))
        xrevrange.return_value = rows

        response = self.client.get("/api/live-profile/")
        payload = json.loads(response.content)

        self.assertEqual(response.status_code, 200)
        self.assertTrue(payload["source_available"])
        self.assertEqual(payload["request_count"], 3)
        self.assertEqual(payload["unique_hosts"], 2)
        self.assertEqual(payload["host_entropy"], 0.9182958340544896)
        self.assertEqual(payload["uri_entropy"], 0.9182958340544896)
        self.assertEqual(payload["mean_interval"], 1)
        self.assertEqual(payload["burstiness"], -1)
        self.assertEqual(payload["method_counts"], {"GET": 2, "POST": 1, "HEAD": 0, "CONNECT": 0})
        self.assertEqual(payload["events"][0]["id"], "3-0")
        self.assertNotIn("ip", payload)
        self.assertNotIn("client_ip", payload["events"][0])

    @patch("main.views.redis_client.xrevrange", return_value=[])
    def test_empty_redis_stream_returns_zero_real_events(self, _xrevrange):
        response = self.client.get("/api/live-profile/")
        payload = json.loads(response.content)

        self.assertEqual(response.status_code, 200)
        self.assertTrue(payload["source_available"])
        self.assertEqual(payload["request_count"], 0)
        self.assertEqual(payload["host_entropy"], 0)
        self.assertEqual(payload["unique_hosts"], 0)
        self.assertEqual(payload["events"], [])
        self.assertFalse(payload["model"]["available"])
        self.assertFalse(payload["model"]["xgboost"]["available"])

    @patch("main.views.redis_client.xrevrange", side_effect=RedisError("redis down"))
    def test_redis_failure_is_returned_as_unavailable_not_fake_metrics(self, _xrevrange):
        response = self.client.get("/api/live-profile/")
        payload = json.loads(response.content)

        self.assertEqual(response.status_code, 503)
        self.assertFalse(payload["source_available"])
        self.assertNotIn("request_count", payload)

    @patch("main.views.redis_client.xrevrange", return_value=[("42-0", {})])
    def test_reset_checkpoint_uses_latest_real_stream_id(self, xrevrange):
        response = self.client.get("/api/live-profile/?checkpoint=1")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(json.loads(response.content), {"cursor": "42-0"})
        xrevrange.assert_called_once()

    @patch("main.views.redis_client.xrevrange", return_value=[])
    def test_reset_cursor_limits_profile_to_events_after_checkpoint(self, xrevrange):
        response = self.client.get("/api/live-profile/?after=42-0")

        self.assertEqual(response.status_code, 200)
        xrevrange.assert_called_once_with(
            "proxy:telemetry:v1",
            max="+",
            min="(42-0",
            count=5000,
        )

    @patch("main.views.get_object_or_404")
    def test_stored_profile_formats_proxy_method_shares_and_entropy(self, get_session):
        get_session.return_value = SimpleNamespace(
            session_id=42,
            ftime=[],
            fcircadian=None,
            fmethod=[0.75, 0.2, 0, 0.05],
            flen=None,
            host_entropy=-0.000000001,
            num_unique_hosts=1,
            ua_entropy=0,
            num_unique_ua=1,
            uri_entropy=0,
            num_unique_uris=1,
            lang_entropy=0,
            num_unique_langs=1,
        )

        response = self.client.get("/session/42/")

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "0.00 bits")
        self.assertContains(response, "75%")
        self.assertContains(response, "20%")
        self.assertContains(response, "5%")

    def test_live_profile_rejects_invalid_stream_cursor(self):
        response = self.client.get("/api/live-profile/?after=not-a-stream-id")

        self.assertEqual(response.status_code, 400)

    @patch("main.views.score_isolation_forest", return_value={"state": "anomaly", "score": -0.12})
    @patch("main.views._load_isolation_forest", return_value=object())
    @patch(
        "main.views._baseline_state",
        return_value=({"status": "trained", "version": "test-version"}, MIN_BASELINE_WINDOWS),
    )
    @patch("main.views.redis_client.xrevrange")
    def test_live_profile_returns_isolation_forest_outlier_score(
        self,
        xrevrange,
        _baseline_state,
        _load_model,
        _score,
    ):
        now = datetime.now(timezone.utc)
        xrevrange.return_value = [
            (f"{index + 1}-0", {
                "timestamp": (now - timedelta(seconds=30 - index)).isoformat(),
                "method": "GET",
                "uri": "/account",
                "host": "bank.example",
                "content_length": "0",
                "duration_ms": "3",
                "status": "200",
            })
            for index in range(30)
        ]

        response = self.client.get("/api/live-profile/")
        payload = json.loads(response.content)

        self.assertEqual(response.status_code, 200)
        self.assertEqual(payload["model"]["name"], "Isolation Forest")
        self.assertTrue(payload["model"]["available"])
        self.assertEqual(payload["model"]["baseline_status"], "trained")
        self.assertEqual(payload["model"]["state"], "anomaly")
        self.assertEqual(payload["model"]["score"], -0.12)
        self.assertIsNone(payload["model"]["confidence"])
        _score.assert_called_once()

    @patch(
        "main.views._baseline_state",
        return_value=({"status": "capturing"}, 0),
    )
    @patch("main.views._collect_baseline_windows")
    def test_baseline_cannot_train_without_enough_real_windows(
        self,
        collect_baseline_windows,
        _baseline_state,
    ):
        response = self.client.post(
            "/api/anomaly-baseline/",
            data=json.dumps({"action": "stop"}),
            content_type="application/json",
        )

        self.assertEqual(response.status_code, 409)
        self.assertEqual(json.loads(response.content)["sample_count"], 0)
        collect_baseline_windows.assert_called_once()


class IsolationForestTests(SimpleTestCase):
    def test_baseline_collection_builds_windows_from_stream_events(self):
        class FakeRedis:
            def __init__(self):
                now = datetime.now(timezone.utc)
                self.rows = [
                    (f"{index + 1}-0", {
                        "timestamp": (now + timedelta(seconds=index)).isoformat(),
                        "method": "GET",
                        "uri": "/account",
                        "host": "bank.example",
                        "content_length": "0",
                        "user_agent": "TestBrowser/1",
                        "accept_language": "uk",
                    })
                    for index in range(75)
                ]
                self.lists = {}
                self.values = {}

            def get(self, key):
                return self.values.get(key, "0-0")

            def xrange(self, *_args, **_kwargs):
                return self.rows

            def rpush(self, key, value):
                self.lists.setdefault(key, []).append(value)

            def ltrim(self, key, start, end):
                values = self.lists.get(key, [])
                self.lists[key] = values[start:] if end == -1 else values[start:end + 1]

            def incr(self, key):
                self.values[key] = int(self.values.get(key, 0)) + 1
                return self.values[key]

            def lrange(self, key, start, end):
                values = self.lists.get(key, [])
                return values[start:] if end == -1 else values[start:end + 1]

            def set(self, key, value):
                self.values[key] = value

        fake_redis = FakeRedis()
        with patch.object(views, "redis_client", fake_redis):
            views._collect_baseline_windows()

        samples = fake_redis.lists[views.ANOMALY_BASELINE_SAMPLES_KEY]
        self.assertEqual(len(samples), MIN_BASELINE_WINDOWS)
        self.assertTrue(all(
            len(json.loads(sample)) == FEATURE_COUNT
            for sample in samples
        ))

    def test_model_trains_and_produces_an_uncalibrated_score(self):
        samples = [
            [float(row + column) for column in range(FEATURE_COUNT)]
            for row in range(MIN_BASELINE_WINDOWS)
        ]

        model = train_isolation_forest(samples)
        result = score_isolation_forest(model, samples[0])

        self.assertIn(result["state"], {"normal", "anomaly"})
        self.assertIsInstance(result["score"], float)

    def test_model_rejects_too_few_baseline_windows(self):
        with self.assertRaises(ValueError):
            train_isolation_forest([[0.0] * FEATURE_COUNT] * (MIN_BASELINE_WINDOWS - 1))

    def test_model_rejects_mismatched_feature_width(self):
        samples = [[0.0] * FEATURE_COUNT for _ in range(MIN_BASELINE_WINDOWS)]
        samples[-1] = [0.0] * (FEATURE_COUNT - 1)

        with self.assertRaises(ValueError):
            train_isolation_forest(samples)
