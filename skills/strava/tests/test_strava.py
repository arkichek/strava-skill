"""Offline protocol, token lifecycle, and resumable-import tests."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stderr, redirect_stdout
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import strava


def config():
    return {"client_id": "123", "client_secret": "SECRET_SENTINEL",
            "authorization_url": "https://www.strava.com/oauth/authorize",
            "token_url": "https://www.strava.com/api/v3/oauth/token",
            "redirect_uri": "http://localhost:8765/callback",
            "scopes": sorted(strava.REQUIRED_SCOPES)}


def bundle(**changes):
    return {"access_token": "ACCESS_SENTINEL", "refresh_token": "REFRESH_SENTINEL",
            "expires_at": time.time() + 3600, "athlete_id": 7,
            "scopes": sorted(strava.REQUIRED_SCOPES), **changes}


class MemoryStore:
    def __init__(self, value=None):
        self.raw = json.dumps(value) if value else None
        self.writes = 0

    def get(self, account):
        return self.raw

    def set(self, account, value):
        self.raw = value
        self.writes += 1

    def delete(self, account):
        self.raw = None


class FakeTransport:
    def __init__(self, handler):
        self.handler = handler
        self.calls = []

    def request(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        return self.handler(method, url, kwargs)


class BaseTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        self.store = MemoryStore(bundle())

    def client(self, handler):
        transport = FakeTransport(handler)
        tokens = strava.TokenManager(config(), self.directory, self.store, transport)
        cache = strava.Cache(self.directory)
        self.addCleanup(cache.db.close)
        return strava.StravaClient(tokens, cache, transport)


class TokenTests(BaseTest):
    def test_valid_token_reused_without_network_and_status_does_not_refresh(self):
        client = self.client(lambda *args: self.fail("Unexpected request"))
        self.assertEqual(client.tokens.access_token(), "ACCESS_SENTINEL")
        self.store.raw = json.dumps(bundle(expires_at=1))
        self.assertTrue(client.tokens.status()["needs_refresh"])
        self.assertEqual(client.transport.calls, [])

    def test_missing_malformed_and_denied_are_distinct(self):
        client = self.client(lambda *args: self.fail("Unexpected request"))
        self.store.raw = None
        with self.assertRaisesRegex(strava.StravaError, "No saved authorization"):
            client.tokens.access_token()
        self.store.raw = "broken json"
        with self.assertRaisesRegex(strava.StravaError, "Malformed"):
            client.tokens.access_token()
        with patch.object(self.store, "get", side_effect=strava.StravaError("Keychain access failed")):
            with self.assertRaisesRegex(strava.StravaError, "Keychain access failed"):
                client.tokens.status()

    def test_refresh_rotates_and_another_manager_reuses_bundle(self):
        self.store.raw = json.dumps(bundle(expires_at=1))
        client = self.client(lambda *args: ({"access_token": "new-access", "refresh_token": "new-refresh",
                                            "expires_at": time.time() + 3600}, {}))
        self.assertEqual(client.tokens.access_token(), "new-access")
        saved = json.loads(self.store.raw)
        self.assertEqual(saved["refresh_token"], "new-refresh")
        self.assertEqual(saved["athlete_id"], 7)
        second = strava.TokenManager(config(), self.directory, self.store, client.transport)
        self.assertEqual(second.access_token(), "new-access")
        self.assertEqual(len(client.transport.calls), 1)

    def test_concurrent_refresh_uses_rotated_token_once(self):
        self.store.raw = json.dumps(bundle(expires_at=1))
        def handler(*args):
            time.sleep(0.03)
            return {"access_token": "rotated", "refresh_token": "rotated-r", "expires_at": time.time() + 3600}, {}
        client = self.client(handler)
        managers = [strava.TokenManager(config(), self.directory / str(i), self.store, client.transport) for i in range(4)]
        with ThreadPoolExecutor(max_workers=4) as pool:
            values = list(pool.map(lambda manager: manager.access_token(), managers))
        self.assertEqual(values, ["rotated"] * 4)
        self.assertEqual(len(client.transport.calls), 1)

    def test_failed_refresh_and_failed_persistence_preserve_record(self):
        original = json.dumps(bundle(expires_at=1))
        self.store.raw = original
        def handler(*args):
            raise strava.HTTPFailure(503)
        client = self.client(handler)
        with self.assertRaises(strava.HTTPFailure):
            client.tokens.access_token()
        self.assertEqual(self.store.raw, original)
        client.transport.handler = lambda *args: ({"access_token": "new", "refresh_token": "new-r", "expires_at": time.time() + 3600}, {})
        with patch.object(self.store, "set", side_effect=strava.StravaError("Could not save tokens")):
            with self.assertRaisesRegex(strava.StravaError, "Could not save"):
                client.tokens.access_token()
        self.assertEqual(self.store.raw, original)

    def test_invalid_grant_and_missing_refresh_token(self):
        self.store.raw = json.dumps(bundle(expires_at=1))
        def handler(*args):
            raise strava.HTTPFailure(400)
        client = self.client(handler)
        with self.assertRaisesRegex(strava.StravaError, "Run auth"):
            client.tokens.access_token()
        with self.assertRaisesRegex(strava.StravaError, "incomplete token"):
            client.tokens.save({"access_token": "new", "expires_at": 123}, previous=bundle())

    def test_401_refreshes_and_retries_once(self):
        def handler(method, url, kwargs):
            if method == "POST":
                return {"access_token": "new", "refresh_token": "r-new", "expires_at": time.time() + 3600}, {}
            if kwargs["token"] == "ACCESS_SENTINEL":
                raise strava.HTTPFailure(401)
            return {"id": 7}, {}
        client = self.client(handler)
        self.assertEqual(client.get("/athlete"), {"id": 7})
        self.assertEqual([c[0] for c in client.transport.calls], ["GET", "POST", "GET"])
        client.transport.handler = lambda *args: (_ for _ in ()).throw(strava.HTTPFailure(401))
        with self.assertRaises(strava.StravaError):
            client.get("/athlete")
        self.assertLessEqual(len(client.transport.calls), 6)

    def test_logout_keeps_cached_activity(self):
        client = self.client(lambda *args: self.fail("Unexpected request"))
        client.cache.put("/activities/1", {"id": 1})
        client.tokens.logout()
        self.assertIsNone(self.store.raw)
        self.assertEqual(client.cache.get("/activities/1")["data"], {"id": 1})


class OAuthTests(BaseTest):
    def test_browser_callback_saves_before_redirect_and_serves_success_page(self):
        client = self.client(lambda *args: ({"access_token": "new", "refresh_token": "r", "expires_at": time.time() + 3600,
                                            "athlete": {"id": 7}}, {}))
        responses = []
        class FakeServer:
            def __init__(inner, address, handler):
                inner.handler = handler

            def handle_request(inner):
                handler = inner.handler.__new__(inner.handler)
                handler.path = "/callback?state=fixed&code=once&scope=activity:read_all,profile:read_all" if not responses else "/connected"
                handler.request_version = "HTTP/1.1"
                handler.requestline = "GET " + handler.path + " HTTP/1.1"
                handler.command = "GET"
                handler.wfile = io.BytesIO()
                handler.do_GET()
                self.assertEqual(json.loads(self.store.raw)["access_token"], "new")
                responses.append(handler.wfile.getvalue())

            def server_close(inner):
                pass
        with patch.object(strava, "HTTPServer", FakeServer), patch.object(strava.secrets, "token_urlsafe", return_value="fixed"), patch.object(strava.time, "monotonic", side_effect=iter(range(20))), redirect_stderr(io.StringIO()):
            result = strava.authorize(config(), client.tokens, no_browser=True)
        self.assertTrue(result["authorized"])
        self.assertIn(b"303", responses[0])
        self.assertIn(b"Location: /connected", responses[0])
        self.assertIn(b"200 OK", responses[1])
        self.assertIn(b"Strava connected", responses[1])
        self.assertEqual(len(client.transport.calls), 1)

    def test_callback_validates_state_scope_and_address(self):
        uri = config()["redirect_uri"]
        query = "?state=expected&code=once&scope=activity:read_all,profile:read_all"
        self.assertEqual(strava.parse_callback(uri + query, "expected", uri)[0], "once")
        for invalid in (query.replace("expected", "attacker"), query.replace("activity:read_all", "activity:read"),
                        "?state=expected&error=access_denied", query + "&state=duplicate"):
            with self.assertRaises(strava.StravaError):
                strava.parse_callback(uri + invalid, "expected", uri)
        with self.assertRaises(strava.StravaError):
            strava.parse_callback("https://example.com/" + query, "expected", uri)

    def test_authorization_saves_complete_bundle_only_after_validation(self):
        client = self.client(lambda *args: ({"access_token": "new", "refresh_token": "r", "expires_at": time.time() + 3600,
                                            "athlete": {"id": 7}}, {}))
        callback = config()["redirect_uri"] + "?state=fixed&code=once&scope=activity:read_all,profile:read_all"
        with patch.object(strava.secrets, "token_urlsafe", return_value="fixed"), patch.object(strava, "getpass", return_value=callback), redirect_stderr(io.StringIO()):
            result = strava.authorize(config(), client.tokens, manual=True, no_browser=True)
        self.assertTrue(result["authorized"])
        self.assertEqual(json.loads(self.store.raw)["access_token"], "new")

    def test_config_is_found_from_another_directory_and_is_private(self):
        path = self.directory / "config.json"
        path.write_text(json.dumps(config()))
        previous = Path.cwd()
        try:
            os.chdir(self.directory)
            with patch.object(strava, "DEFAULT_CONFIG", path):
                self.assertEqual(strava.load_config()["client_id"], "123")
            self.assertTrue(strava.DEFAULT_CONFIG.is_absolute())
        finally:
            os.chdir(previous)
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)


class DataTests(BaseTest):
    def test_pagination_keeps_private_activities_and_continues_short_pages(self):
        pages = {1: [{"id": 1, "visibility": "only_me"}], 2: [{"id": 2}], 3: []}
        client = self.client(lambda method, url, kwargs: (pages[kwargs["params"]["page"]], {}))
        items = list(client.activities(after=123))
        self.assertEqual([x["id"] for x in items], [1, 2])
        self.assertEqual(items[0]["visibility"], "only_me")
        self.assertEqual(len(client.cache.summaries()), 2)

    def test_stream_types_and_optional_restrictions_are_preserved(self):
        payload = {"latlng": {"data": [[52.1, 4.2], [52.2, 4.3]], "original_size": 2},
                   "moving": {"data": [True, False]}, "time": {"data": [0, 1]}}
        client = self.client(lambda *args: (payload, {}))
        self.assertEqual(client.streams(1)["data"], payload)
        def forbidden(*args):
            raise strava.HTTPFailure(403)
        client.transport.handler = forbidden
        self.assertEqual(client.resource("/activities/1/zones", optional=True)["status"], "restricted")
        self.assertEqual(client.streams(1)["data"]["moving"]["data"], [True, False])

    def test_rate_limits_handle_both_families_and_checkpoint_429(self):
        self.assertEqual(strava.rate_pause({"x-readratelimit-limit": "100,1000", "x-readratelimit-usage": "100,2"}, 1000), 1801)
        self.assertEqual(strava.rate_pause({"x-ratelimit-limit": "200,2000", "x-ratelimit-usage": "1,2000"}, 1000), 86401)
        def rate_limited(*args):
            raise strava.HTTPFailure(429, {"Retry-After": "30"})
        client = self.client(rate_limited)
        result = client.sync(max_requests=2)
        self.assertTrue(result["paused"])
        self.assertEqual(client.cache.meta("recent")["page"], 1)
        with self.assertRaises(strava.Paused):
            client.get("/athlete")
        self.assertEqual(len(client.transport.calls), 1)

    def test_sync_resumes_recent_and_history_without_repeating_completed_jobs(self):
        now = strava.utc_now()
        activities = [{"id": 1, "start_date": now, "sport_type": "Run", "visibility": "only_me"},
                      {"id": 2, "start_date": now, "sport_type": "WeightTraining"}]
        old = {"id": 3, "start_date": "2020-01-01T00:00:00Z", "sport_type": "Run"}
        def handler(method, url, kwargs):
            if url.endswith("/athlete/activities"):
                page = kwargs["params"]["page"]
                return ((activities if "after" in kwargs["params"] else activities + [old]) if page == 1 else []), {}
            if url.endswith("/streams"):
                return {"time": {"data": [0, 1]}}, {}
            if url.endswith(("/laps", "/zones")):
                return [], {}
            return next(a for a in activities + [old] if url.endswith("/" + str(a["id"]))), {}
        client = self.client(handler)
        first = client.sync(max_requests=3)
        self.assertTrue(first["paused"])
        for _ in range(20):
            result = client.sync(max_requests=3)
            if not result["paused"]:
                break
        self.assertFalse(result["paused"])
        self.assertTrue(result["coverage"]["historical"]["complete"])
        streams = [c for c in client.transport.calls if c[1].endswith("/streams")]
        self.assertEqual(len(streams), 2)
        self.assertEqual(client.cache.get("/activities/3")["data"]["id"], 3)
        self.assertEqual(client.cache.get("/activities/3/streams")["status"], "not_fetched")

    def test_review_and_best_efforts_keep_provenance_missing_metrics_and_categories(self):
        client = self.client(lambda *args: self.fail("Offline report contacted Strava"))
        for activity_id, sport, flagged, elapsed in [(1, "Run", False, 3000), (2, "VirtualRun", False, 2500),
                                                    (3, "Run", True, 2000)]:
            activity = {"id": activity_id, "sport_type": sport, "flagged": flagged, "start_date": strava.utc_now(),
                        "visibility": "only_me", "distance": 10000,
                        "best_efforts": [{"name": "10k", "distance": 10000, "elapsed_time": elapsed}]}
            client.cache.add_summaries([activity])
            client.cache.put(f"/activities/{activity_id}", activity)
        result = client.best_efforts()
        self.assertEqual(result["best_efforts"]["running"][0]["elapsed_seconds"], 3000)
        self.assertEqual(result["best_efforts"]["virtual"][0]["activity_id"], 2)
        self.assertEqual(result["best_efforts"]["flagged"][0]["activity_id"], 3)
        self.assertIn("verified_at", result["best_efforts"]["running"][0])
        review = client.review()
        self.assertEqual(review["totals_by_strava_sport_type"]["Run"]["distance_m"], 20000)
        self.assertIsNone(review["totals_by_strava_sport_type"]["Run"]["moving_seconds"])
        self.assertIn("average_heartrate", review["activities"][0]["missing_measurements"])
        self.assertEqual(review["activities"][0]["streams"]["status"], "not_fetched")

    def test_raw_private_payloads_and_unknown_fields_are_not_projected_away(self):
        data = {"id": 1, "description": "Intervals", "visibility": "only_me", "future_field": {"nested": True},
                "splits_metric": [{"distance": 1000}], "perceived_exertion": 8}
        client = self.client(lambda *args: (data, {}))
        self.assertEqual(client.resource("/activities/1")["data"], data)
        self.assertEqual(client.cache.directory.stat().st_mode & 0o777, 0o700)
        self.assertEqual((client.cache.directory / "activities.sqlite3").stat().st_mode & 0o777, 0o600)

    def test_completed_rescan_removes_deleted_activity_from_reports(self):
        client = self.client(lambda *args: ([], {}))
        activity = {"id": 1, "start_date": strava.utc_now(), "sport_type": "Run", "distance": 10000}
        client.cache.add_summaries([activity])
        client.cache.put("/activities/1", activity)
        client.cache.put("/activities/1/streams", {"time": {"data": [0]}})
        result = client.sync(historical=False)
        self.assertFalse(result["paused"])
        self.assertEqual(client.review()["activities"], [])
        self.assertEqual(client.cache.get("/activities/1")["status"], "not_fetched")

    def test_cache_cannot_be_reused_for_another_application_or_athlete(self):
        client = self.client(lambda *args: ({"id": 7}, {}))
        client.get("/athlete")
        self.store.raw = json.dumps(bundle(athlete_id=8))
        with self.assertRaisesRegex(strava.StravaError, "another athlete"):
            client.get("/athlete")
        changed = {**config(), "client_id": "456"}
        tokens = strava.TokenManager(changed, self.directory, self.store, client.transport)
        with self.assertRaisesRegex(strava.StravaError, "another Strava application"):
            strava.StravaClient(tokens, client.cache)


class TransportTests(BaseTest):
    def test_http_retries_count_against_sync_request_budget(self):
        from urllib.error import URLError
        client = self.client(lambda *args: self.fail("Unexpected fake transport request"))
        client.transport = strava.Transport()
        client.remaining = 1
        with patch.object(client.transport.opener, "open", side_effect=URLError("offline")) as opening, patch.object(strava.time, "sleep"):
            with self.assertRaisesRegex(strava.Paused, "budget"):
                client.get("/athlete")
        self.assertEqual(opening.call_count, 1)

    def test_transient_failures_retry_with_bounded_backoff(self):
        from urllib.error import URLError
        transport = strava.Transport()
        with patch.object(transport.opener, "open", side_effect=URLError("SECRET_SENTINEL")) as opening, patch.object(strava.time, "sleep") as sleep:
            with self.assertRaises(strava.StravaError) as raised:
                transport.request("GET", strava.API_URL + "/athlete", token="ACCESS_SENTINEL")
            self.assertEqual(opening.call_count, 3)
            self.assertEqual(sleep.call_count, 2)
            self.assertNotIn("SENTINEL", str(raised.exception))
            opening.reset_mock()
            with self.assertRaises(strava.StravaError):
                transport.request("POST", config()["token_url"], form={"client_secret": "SECRET_SENTINEL"})
            self.assertEqual(opening.call_count, 1)

    def test_keychain_backend_is_explicit_and_redacts_backend_errors(self):
        with patch("keyring.backends.macOS.Keyring") as backend:
            backend.return_value.get_password.side_effect = RuntimeError("SECRET_SENTINEL")
            store = strava.KeychainStore()
            with self.assertRaises(strava.StravaError) as raised:
                store.get("oauth:123")
            self.assertNotIn("SENTINEL", str(raised.exception))
            backend.assert_called_once()


if __name__ == "__main__":
    unittest.main()
