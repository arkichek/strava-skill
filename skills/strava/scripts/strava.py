#!/usr/bin/env python3
"""Read-only Strava client. Credentials: adjacent config; OAuth tokens: Keychain."""
from __future__ import annotations

import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import fcntl
from getpass import getpass
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import math
import os
from pathlib import Path
import secrets
import sqlite3
import sys
import tempfile
import time
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, urlencode, urlsplit
from urllib.request import Request, build_opener, HTTPRedirectHandler
import webbrowser

SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_CONFIG = SCRIPT_DIR / "strava_config.json"
DEFAULT_DATA = SCRIPT_DIR.parent / ".strava"
API_URL = "https://www.strava.com/api/v3"
SERVICE = "personal-trainer.strava"
REQUIRED_SCOPES = {"activity:read_all", "profile:read_all"}
RUN_TYPES = {"Run", "TrailRun", "VirtualRun"}
STREAM_KEYS = ("time", "distance", "latlng", "altitude", "velocity_smooth",
               "heartrate", "cadence", "watts", "temp", "moving", "grade_smooth")
UTC = timezone.utc


class StravaError(Exception):
    """Safe, user-facing error. Never include HTTP bodies or credential values."""


class HTTPFailure(StravaError):
    def __init__(self, status, headers=None):
        self.status = status
        self.headers = {k.lower(): v for k, v in (headers or {}).items()}
        super().__init__(f"Strava returned HTTP {status}.")


class Paused(StravaError):
    pass


def utc_now():
    return datetime.now(UTC).isoformat()


def scopes_set(value):
    return set(value.replace(",", " ").split()) if isinstance(value, str) else set(value)


def private_dir(path):
    path = Path(path)
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    path.chmod(0o700)
    return path


@contextmanager
def process_lock(path):
    path = Path(path)
    private_dir(path.parent)
    fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        os.fchmod(fd, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def load_config(path=None):
    path = Path(path) if path else DEFAULT_CONFIG
    try:
        if path.is_symlink():
            raise StravaError("Configuration must be a regular file, not a symlink.")
        path.chmod(0o600)
        config = json.loads(path.read_text())
        if not isinstance(config, dict):
            raise ValueError()
        for key in ("client_id", "client_secret", "authorization_url", "token_url", "redirect_uri", "scopes"):
            if not config.get(key):
                raise ValueError()
        if not str(config["client_id"]).isdigit() or not isinstance(config["client_secret"], str):
            raise ValueError()
        if config["authorization_url"] != "https://www.strava.com/oauth/authorize":
            raise ValueError()
        if config["token_url"] not in {"https://www.strava.com/api/v3/oauth/token", "https://www.strava.com/oauth/token"}:
            raise ValueError()
        callback = urlsplit(config["redirect_uri"])
        if (callback.scheme != "http" or callback.hostname not in {"localhost", "127.0.0.1"}
                or not callback.port or callback.query or callback.fragment or callback.username):
            raise ValueError()
        if not REQUIRED_SCOPES <= scopes_set(config["scopes"]):
            raise StravaError("Configuration scopes must include activity:read_all and profile:read_all.")
        return config
    except FileNotFoundError:
        raise StravaError("Configuration missing. Copy scripts/strava_config.example.json to scripts/strava_config.json.") from None
    except (OSError, ValueError, TypeError, AttributeError):
        raise StravaError("Cannot read configuration: check its permissions and required fields.") from None


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class Transport:
    """HTTPS JSON transport with bounded retries and redacted failures."""
    def __init__(self):
        self.opener = build_opener(NoRedirect())

    def request(self, method, url, *, params=None, form=None, token=None, on_retry=None):
        if params:
            url += "?" + urlencode(params)
        headers = {"Accept": "application/json", "User-Agent": "PersonalTrainerStrava/1.0"}
        if token:
            headers["Authorization"] = "Bearer " + token
        body = urlencode(form).encode() if form else None
        if form:
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        # OAuth refresh is deliberately not retried: its refresh token may have rotated.
        attempts = 3 if method == "GET" else 1
        for attempt in range(attempts):
            if attempt and on_retry:
                on_retry()
            try:
                with self.opener.open(Request(url, data=body, headers=headers, method=method), timeout=30) as response:
                    data = response.read()
                    return json.loads(data) if data else None, {k.lower(): v for k, v in response.headers.items()}
            except HTTPError as error:
                status, response_headers = error.code, dict(error.headers)
                error.close()
                quota_exhausted = rate_pause({k.lower(): v for k, v in response_headers.items()})
                if quota_exhausted or status not in {500, 502, 503, 504} or attempt == attempts - 1:
                    raise HTTPFailure(status, response_headers) from None
            except (URLError, TimeoutError, ConnectionError, OSError):
                if attempt == attempts - 1:
                    raise StravaError("Strava network request failed; saved credentials and sync progress were retained.") from None
            except (ValueError, UnicodeError):
                raise StravaError("Strava returned an invalid JSON response.") from None
            time.sleep(2 ** attempt)


class KeychainStore:
    def __init__(self):
        try:
            from keyring.backends.macOS import Keyring
            self.backend = Keyring()
        except Exception:
            raise StravaError("macOS Keychain unavailable. Use the project virtual environment with requirements.txt installed.") from None

    def get(self, account):
        try:
            return self.backend.get_password(SERVICE, account)
        except Exception:
            raise StravaError("Keychain access failed or was denied; unlock Keychain and allow access, then retry.") from None

    def set(self, account, value):
        try:
            self.backend.set_password(SERVICE, account, value)
        except Exception:
            raise StravaError("Could not save tokens in Keychain; no plaintext fallback was used.") from None

    def delete(self, account):
        try:
            if self.backend.get_password(SERVICE, account) is not None:
                self.backend.delete_password(SERVICE, account)
        except Exception:
            raise StravaError("Could not remove tokens from Keychain.") from None


class TokenManager:
    def __init__(self, config, data_dir=DEFAULT_DATA, store=None, transport=None, clock=time.time):
        self.config, self.clock = config, clock
        self.data_dir = Path(data_dir)
        self._store = store
        self.transport = transport or Transport()
        self.account = "oauth:" + str(config["client_id"])
        # Keychain items are shared across data directories, so their lock is too.
        self.lock_path = (Path(tempfile.gettempdir()) / f"personal-trainer-strava-{os.getuid()}"
                          / (str(config["client_id"]) + ".lock"))

    @property
    def store(self):
        if self._store is None:
            self._store = KeychainStore()
        return self._store

    def load(self):
        raw = self.store.get(self.account)
        if raw is None:
            return None
        try:
            bundle = json.loads(raw)
            if not isinstance(bundle, dict):
                raise ValueError()
            for key in ("access_token", "refresh_token"):
                if not isinstance(bundle[key], str) or not bundle[key]:
                    raise ValueError()
            if not isinstance(bundle["expires_at"], (int, float)) or not math.isfinite(bundle["expires_at"]):
                raise ValueError()
            if not isinstance(bundle["athlete_id"], int) or not isinstance(bundle["scopes"], list):
                raise ValueError()
            if not REQUIRED_SCOPES <= scopes_set(bundle["scopes"]):
                raise StravaError("Saved authorization lacks required scopes. Run auth again.")
            return bundle
        except (ValueError, TypeError, KeyError):
            raise StravaError("Malformed Keychain token record. Run auth to replace it.") from None

    def save(self, response, granted_scopes=None, previous=None):
        try:
            bundle = {
                "access_token": response["access_token"],
                "refresh_token": response["refresh_token"],
                "expires_at": response["expires_at"],
                "scopes": sorted(scopes_set(response.get("scope") or granted_scopes or previous["scopes"])),
                "athlete_id": (response.get("athlete") or {}).get("id") or (previous or {}).get("athlete_id"),
            }
            if (not all(isinstance(bundle[k], str) and bundle[k] for k in ("access_token", "refresh_token"))
                    or not isinstance(bundle["expires_at"], (int, float))
                    or not math.isfinite(bundle["expires_at"])
                    or not isinstance(bundle["athlete_id"], int)):
                raise ValueError()
        except (TypeError, KeyError, ValueError, AttributeError):
            raise StravaError("Strava returned an incomplete token response; previous Keychain record retained.") from None
        if not REQUIRED_SCOPES <= set(bundle["scopes"]):
            raise StravaError("Private activities and profile access were not both granted. Run auth again.")
        self.store.set(self.account, json.dumps(bundle))
        return bundle

    def access_token(self, rejected_token=None):
        bundle = self.load()
        if bundle is None:
            raise StravaError("No saved authorization. Run: python scripts/strava.py auth")
        if rejected_token is None and bundle["expires_at"] > self.clock() + 60:
            return bundle["access_token"]
        with process_lock(self.lock_path):
            bundle = self.load()
            if bundle is None:
                raise StravaError("No saved authorization. Run auth.")
            if (bundle["expires_at"] > self.clock() + 60
                    and (rejected_token is None or bundle["access_token"] != rejected_token)):
                return bundle["access_token"]
            try:
                response, _ = self.transport.request("POST", self.config["token_url"], form={
                    "client_id": self.config["client_id"], "client_secret": self.config["client_secret"],
                    "grant_type": "refresh_token", "refresh_token": bundle["refresh_token"],
                })
            except HTTPFailure as error:
                if error.status in {400, 401, 403}:
                    raise StravaError("Refresh credentials rejected. Run auth to authorize again.") from None
                raise
            return self.save(response, previous=bundle)["access_token"]

    def status(self):
        bundle = self.load()
        if bundle is None:
            return {"authorized": False, "action": "Run auth"}
        return {"authorized": True, "athlete_id": bundle["athlete_id"], "scopes": bundle["scopes"],
                "expires_at": datetime.fromtimestamp(bundle["expires_at"], UTC).isoformat(),
                "needs_refresh": bundle["expires_at"] <= self.clock() + 60}

    def logout(self):
        with process_lock(self.lock_path):
            self.store.delete(self.account)


def parse_callback(url, expected_state, redirect_uri):
    try:
        received, expected = urlsplit(url), urlsplit(redirect_uri)
        if ((received.scheme, received.hostname, received.port, received.path)
                != (expected.scheme, expected.hostname, expected.port, expected.path)):
            raise StravaError("Callback address does not match the configured localhost callback.")
        query = parse_qs(received.query)
        if len(query.get("state", [])) != 1 or not secrets.compare_digest(query["state"][0], expected_state):
            raise StravaError("OAuth state mismatch; authorization was not saved.")
        if "error" in query:
            raise StravaError("Strava authorization was declined.")
        if len(query.get("code", [])) != 1:
            raise StravaError("Authorization callback has no unique code.")
        scopes = scopes_set(query.get("scope", [""])[0])
        if not REQUIRED_SCOPES <= scopes:
            raise StravaError("Grant private activity and profile access on the authorization screen.")
        return query["code"][0], scopes
    except ValueError:
        raise StravaError("Invalid callback URL.") from None


def authorize(config, tokens, *, manual=False, timeout=180, no_browser=False):
    state = secrets.token_urlsafe(32)
    url = config["authorization_url"] + "?" + urlencode({
        "client_id": config["client_id"], "redirect_uri": config["redirect_uri"],
        "response_type": "code", "approval_prompt": "force", "state": state,
        "scope": ",".join(sorted(scopes_set(config["scopes"]))),
    })
    callback = urlsplit(config["redirect_uri"])
    result = {}

    def exchange(code, granted):
        with process_lock(tokens.lock_path):
            response, _ = tokens.transport.request("POST", config["token_url"], form={
                "client_id": config["client_id"], "client_secret": config["client_secret"],
                "grant_type": "authorization_code", "code": code,
                "redirect_uri": config["redirect_uri"],
            })
            tokens.save(response, granted_scopes=granted)
        result["authorized"] = True

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass  # HTTP request paths contain authorization codes.

        def do_GET(self):
            if urlsplit(self.path).path == "/connected" and result.get("authorized"):
                message = (b"<!doctype html><html><head><title>Strava connected</title></head>"
                           b"<body><h1>Strava connected</h1><p>Authorization saved in macOS Keychain. "
                           b"You can close this tab and return to Codex.</p></body></html>")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(message)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(message)
                return
            if urlsplit(self.path).path != callback.path:
                self.send_error(404)
                return
            try:
                code, granted = parse_callback(config["redirect_uri"].split("?")[0] + "?" + urlsplit(self.path).query,
                                               state, config["redirect_uri"])
                if not result.get("authorized"):
                    try:
                        exchange(code, granted)
                    except StravaError as error:
                        result["fatal_error"] = error
                        raise
                # Keep the listener alive for the browser's next request and
                # remove the one-time authorization code from the visible URL.
                self.send_response(303)
                self.send_header("Location", "/connected")
                message = b""
            except StravaError as error:
                # Unsolicited invalid requests must not terminate the real flow.
                result["last_error"] = str(error)
                message = b"Authorization invalid. Retry from the terminal."
                self.send_response(400)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(message)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(message)

    server = None
    if not manual:
        try:
            server = HTTPServer(("127.0.0.1", callback.port), Handler)
            server.timeout = 0.5
        except OSError:
            print("Local callback listener unavailable; using pasted-redirect mode.", file=sys.stderr)
            manual = True
    print("Open this URL and grant the requested access:\n" + url, file=sys.stderr)
    if not no_browser:
        try:
            webbrowser.open(url)
        except webbrowser.Error:
            pass
    try:
        if not manual:
            deadline = time.monotonic() + timeout
            while not result.get("authorized") and "fatal_error" not in result and time.monotonic() < deadline:
                server.handle_request()
        if "fatal_error" in result:
            raise result["fatal_error"]
        if not result.get("authorized"):
            pasted = getpass("Paste the full localhost redirect URL (input hidden): ")
            code, granted = parse_callback(pasted, state, config["redirect_uri"])
            exchange(code, granted)
        elif server:
            # Safari may open another connection for the success redirect.
            deadline = time.monotonic() + 3
            while time.monotonic() < deadline:
                server.handle_request()
    finally:
        if server:
            server.server_close()
    return {"authorized": True, "storage": "macOS Keychain"}


class Cache:
    def __init__(self, directory=DEFAULT_DATA):
        self.directory = private_dir(directory)
        path = self.directory / "activities.sqlite3"
        fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
        os.fchmod(fd, 0o600)
        os.close(fd)
        self.db = sqlite3.connect(path)
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS resources (
                key TEXT PRIMARY KEY, payload TEXT, status TEXT NOT NULL, fetched_at TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS activities (id INTEGER PRIMARY KEY, summary TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS jobs (
                stage TEXT, activity_id INTEGER, resource TEXT, done INTEGER DEFAULT 0,
                PRIMARY KEY(stage, activity_id, resource));
            CREATE TABLE IF NOT EXISTS scan_seen (
                stage TEXT, activity_id INTEGER, PRIMARY KEY(stage, activity_id));
        """)
        self.db.commit()

    def meta(self, key, default=None):
        row = self.db.execute("SELECT value FROM metadata WHERE key=?", (key,)).fetchone()
        return json.loads(row[0]) if row else default

    def set_meta(self, key, value):
        with self.db:
            self.db.execute("INSERT OR REPLACE INTO metadata VALUES (?,?)", (key, json.dumps(value)))

    def put(self, key, payload, status="available"):
        with self.db:
            self.db.execute("INSERT OR REPLACE INTO resources VALUES (?,?,?,?)",
                            (key, json.dumps(payload), status, utc_now()))

    def get(self, key):
        row = self.db.execute("SELECT payload,status,fetched_at FROM resources WHERE key=?", (key,)).fetchone()
        if not row:
            return {"status": "not_fetched", "data": None, "fetched_at": None}
        return {"data": json.loads(row[0]), "status": row[1], "fetched_at": row[2]}

    def add_summaries(self, activities):
        with self.db:
            self.db.executemany("INSERT OR REPLACE INTO activities VALUES (?,?)",
                                [(a["id"], json.dumps(a)) for a in activities])

    def summaries(self):
        return [json.loads(row[0]) for row in self.db.execute("SELECT summary FROM activities ORDER BY id DESC")]

    def coverage(self):
        historical = self.meta("historical", {})
        recent = self.meta("recent", {})
        pending = dict(self.db.execute("SELECT stage,COUNT(*) FROM jobs WHERE done=0 GROUP BY stage"))
        unavailable = dict(self.db.execute("SELECT status,COUNT(*) FROM resources WHERE status!='available' GROUP BY status"))
        return {"recent": recent, "historical": historical, "pending_jobs": pending,
                "unavailable_resources": unavailable,
                "cached_activity_count": self.db.execute("SELECT COUNT(*) FROM activities").fetchone()[0],
                "limitation": "Coverage describes API-accessible activities as of the scan; missing/deleted/unrecorded efforts are unknown."}


def rate_pause(headers, now=None):
    now = time.time() if now is None else now
    reset_times = []
    for prefix in ("x-ratelimit", "x-readratelimit"):
        try:
            limits = [int(x) for x in headers[prefix + "-limit"].split(",")]
            usage = [int(x) for x in headers[prefix + "-usage"].split(",")]
            if usage[0] >= limits[0]:
                reset_times.append((int(now) // 900 + 1) * 900 + 1)
            if usage[1] >= limits[1]:
                reset_times.append((int(now) // 86400 + 1) * 86400 + 1)
        except (KeyError, ValueError, IndexError):
            continue
    return max(reset_times) if reset_times else None


class StravaClient:
    def __init__(self, tokens, cache, transport=None):
        self.tokens, self.cache = tokens, cache
        self.transport = transport or tokens.transport
        self.remaining = None
        client_id = str(tokens.config["client_id"])
        owner = cache.meta("client_id")
        if owner is not None and owner != client_id:
            raise StravaError("Cache belongs to another Strava application. Select a separate --data-dir.")
        cache.set_meta("client_id", client_id)

    def get(self, path, params=None):
        for attempt in range(2):
            self._before_request()
            token = self.tokens.access_token() if attempt == 0 else self.tokens.access_token(rejected_token=token)
            athlete_id = self.tokens.load()["athlete_id"]
            owner = self.cache.meta("athlete_id")
            if owner is not None and owner != athlete_id:
                raise StravaError("Cache belongs to another athlete. Select a separate --data-dir.")
            self.cache.set_meta("athlete_id", athlete_id)
            try:
                data, headers = self.transport.request("GET", API_URL + path, params=params, token=token,
                                                       on_retry=self._before_request)
            except HTTPFailure as error:
                self._save_rate(error.headers, error.status)
                if error.status == 401 and attempt == 0:
                    continue
                if error.status == 401:
                    raise StravaError("Authorization rejected after one refresh. Run auth again.") from None
                if error.status == 429:
                    retry = self.cache.meta("rate")["retry_at"]
                    raise Paused("Rate limit reached; retry after " + datetime.fromtimestamp(retry, UTC).isoformat()) from None
                raise
            self._save_rate(headers)
            return data

    def _before_request(self):
        rate = self.cache.meta("rate", {})
        if rate.get("retry_at", 0) > time.time():
            raise Paused("Rate limit reached; retry after " + datetime.fromtimestamp(rate["retry_at"], UTC).isoformat())
        if self.remaining is not None:
            if self.remaining <= 0:
                raise Paused("Request budget reached. Run sync again to resume.")
            self.remaining -= 1

    def _save_rate(self, headers, status=200):
        headers = {k.lower(): v for k, v in headers.items()}
        retry_at = rate_pause(headers)
        if status == 429:
            try:
                from email.utils import parsedate_to_datetime
                value = headers["retry-after"]
                retry = time.time() + float(value) if value.isdigit() else parsedate_to_datetime(value).timestamp()
            except (KeyError, ValueError, TypeError):
                retry = (int(time.time()) // 900 + 1) * 900 + 1
            retry_at = max(retry_at or 0, retry)
        # Headers may be absent on errors; retain known state then.
        if headers or status == 429:
            self.cache.set_meta("rate", {"headers": {k: v for k, v in headers.items() if "ratelimit" in k},
                                         "retry_at": retry_at or 0, "observed_at": utc_now()})

    def resource(self, path, params=None, *, refresh=False, optional=False):
        # Streams are always fetched with the full supported key set, cached once.
        cached = self.cache.get(path)
        if not refresh and cached["status"] != "not_fetched":
            return cached
        try:
            data = self.get(path, params)
            self.cache.put(path, data, "empty" if data in (None, {}, []) else "available")
        except HTTPFailure as error:
            if not optional or error.status not in {403, 404}:
                raise
            self.cache.put(path, None, "restricted" if error.status == 403 else "unavailable")
        return self.cache.get(path)

    def athlete(self, refresh=True):
        profile = self.resource("/athlete", refresh=refresh)
        athlete_id = profile["data"]["id"]
        return {"profile": profile,
                "zones": self.resource("/athlete/zones", refresh=refresh, optional=True),
                "public_only_stats": self.resource(f"/athletes/{athlete_id}/stats", refresh=refresh, optional=True),
                "stats_limitation": "Strava aggregate stats include Everyone activities only; use review totals for cached private-inclusive training."}

    def activities(self, *, after=None, before=None):
        page = 1
        while True:
            params = {"page": page, "per_page": 200}
            params.update({k: v for k, v in {"after": after, "before": before}.items() if v is not None})
            items = self.get("/athlete/activities", params)
            if not isinstance(items, list):
                raise StravaError("Unexpected activity list response.")
            if not items:
                return
            self.cache.add_summaries(items)
            yield from items
            page += 1

    def activity(self, activity_id, refresh=False):
        base = f"/activities/{activity_id}"
        return {"detail": self.resource(base, {"include_all_efforts": "true"}, refresh=refresh),
                "laps": self.resource(base + "/laps", refresh=refresh, optional=True),
                "zones": self.resource(base + "/zones", refresh=refresh, optional=True)}

    def streams(self, activity_id, refresh=False):
        return self.resource(f"/activities/{activity_id}/streams",
                             {"keys": ",".join(STREAM_KEYS), "key_by_type": "true"},
                             refresh=refresh, optional=True)

    def sync(self, days=90, historical=True, refresh_history=False, refresh_streams=False, max_requests=80):
        self.remaining = max_requests
        result = {"paused": False}
        try:
            # Only one sync may manipulate job/checkpoint state at a time.
            with process_lock(self.cache.directory / "sync.lock"):
                history_state = self.cache.meta("historical", {})
                recent_state = self.cache.meta("recent", {})
                # Finish an interrupted historical job before starting another recent snapshot.
                if not (historical and history_state and not history_state.get("complete")
                        and recent_state.get("complete")):
                    self._sync_stage("recent", days, refresh_streams=refresh_streams)
                if historical:
                    self._sync_stage("historical", days, reset=refresh_history)
        except Paused as error:
            result.update(paused=True, reason=str(error))
        finally:
            self.remaining = None
        return {**result, "coverage": self.cache.coverage()}

    def _sync_stage(self, stage, days, reset=False, refresh_streams=False):
        state = self.cache.meta(stage)
        # Resume a fixed snapshot; start a new recent scan only after completion.
        if (reset and state and state.get("complete")) or state is None or (stage == "recent" and state.get("complete")):
            before = int(time.time()) + 1
            state = {"after": before - days * 86400 if stage == "recent" else None,
                     "before": before, "page": 1, "listed": False, "complete": False,
                     "started_at": utc_now(), "refresh_streams": refresh_streams,
                     "refresh_history": reset}
            with self.cache.db:
                self.cache.db.execute("DELETE FROM jobs WHERE stage=?", (stage,))
                self.cache.db.execute("DELETE FROM scan_seen WHERE stage=?", (stage,))
            self.cache.set_meta(stage, state)
        if state.get("complete"):
            return
        while not state["listed"]:
            params = {"page": state["page"], "per_page": 200, "before": state["before"]}
            if state["after"] is not None:
                params["after"] = state["after"]
            items = self.get("/athlete/activities", params)
            if not isinstance(items, list):
                raise StravaError("Unexpected activity list response.")
            self.cache.add_summaries(items)
            with self.cache.db:
                for item in items:
                    self.cache.db.execute("INSERT OR IGNORE INTO scan_seen VALUES (?,?)", (stage, item["id"]))
                    if stage == "historical" and item.get("sport_type", item.get("type")) not in RUN_TYPES:
                        continue
                    resources = ("detail", "laps", "zones", "streams") if stage == "recent" else ("detail",)
                    for resource in resources:
                        self.cache.db.execute("INSERT OR IGNORE INTO jobs(stage,activity_id,resource) VALUES (?,?,?)",
                                              (stage, item["id"], resource))
            state["page"] += 1
            state["listed"] = not items
            self.cache.set_meta(stage, state)
        # Reconcile only after every page of this fixed snapshot was listed.
        seen = {row[0] for row in self.cache.db.execute("SELECT activity_id FROM scan_seen WHERE stage=?", (stage,))}
        for summary in self.cache.summaries():
            try:
                start = datetime.fromisoformat(summary["start_date"].replace("Z", "+00:00")).timestamp()
            except (KeyError, ValueError):
                continue
            in_window = (state["after"] is None or start > state["after"]) and start < state["before"]
            if in_window and summary["id"] not in seen:
                base = f"/activities/{summary['id']}"
                with self.cache.db:
                    self.cache.db.execute("DELETE FROM activities WHERE id=?", (summary["id"],))
                    self.cache.db.execute("DELETE FROM resources WHERE key=? OR key LIKE ?", (base, base + "/%"))
        jobs = self.cache.db.execute("SELECT activity_id,resource FROM jobs WHERE stage=? AND done=0 ORDER BY activity_id DESC,resource",
                                     (stage,)).fetchall()
        for activity_id, resource in jobs:
            base = f"/activities/{activity_id}"
            refresh = stage == "recent" or state.get("refresh_history", False)
            if resource == "streams":
                self.streams(activity_id, refresh=state["refresh_streams"])
            else:
                path = base if resource == "detail" else base + "/" + resource
                params = {"include_all_efforts": "true"} if resource == "detail" else None
                self.resource(path, params, refresh=refresh, optional=True)
            with self.cache.db:
                self.cache.db.execute("UPDATE jobs SET done=1 WHERE stage=? AND activity_id=? AND resource=?",
                                      (stage, activity_id, resource))
        state.update(complete=True, completed_at=utc_now())
        self.cache.set_meta(stage, state)

    def best_efforts(self):
        groups = {"running": {}, "virtual": {}, "flagged": {}}
        availability = {"listed_runs": 0, "runs_with_details": 0, "runs_with_best_efforts_field": 0,
                        "runs_with_nonempty_best_efforts": 0}
        for summary in self.cache.summaries():
            if summary.get("sport_type", summary.get("type")) not in RUN_TYPES:
                continue
            availability["listed_runs"] += 1
            record = self.cache.get(f"/activities/{summary['id']}")
            activity = record["data"]
            if not activity or activity.get("sport_type", activity.get("type")) not in RUN_TYPES:
                continue
            availability["runs_with_details"] += 1
            availability["runs_with_best_efforts_field"] += int("best_efforts" in activity)
            availability["runs_with_nonempty_best_efforts"] += int(bool(activity.get("best_efforts")))
            group = "flagged" if activity.get("flagged") else "virtual" if activity.get("sport_type", activity.get("type")) == "VirtualRun" else "running"
            for effort in activity.get("best_efforts") or []:
                elapsed = effort.get("elapsed_time")
                if not isinstance(elapsed, (int, float)) or elapsed <= 0:
                    continue
                label = effort.get("name") or str(effort.get("distance"))
                candidate = {"distance_label": label, "distance_m": effort.get("distance"),
                             "elapsed_seconds": elapsed, "achievement_date": effort.get("start_date") or activity.get("start_date"),
                             "activity_id": activity["id"], "activity_url": f"https://www.strava.com/activities/{activity['id']}",
                             "verified_at": record["fetched_at"], "sport_type": activity.get("sport_type", activity.get("type")),
                             "source": "Strava-detected best effort; not an official race result", "raw_effort": effort}
                if label not in groups[group] or elapsed < groups[group][label]["elapsed_seconds"]:
                    groups[group][label] = candidate
        return {"best_efforts": {k: list(v.values()) for k, v in groups.items()},
                "coverage": self.cache.coverage(), "effort_availability": availability,
                "limitation": "Fastest returned efforts in scanned activity details, not a guaranteed lifetime record list."}

    def review(self, days=42, include_streams=False):
        cutoff = time.time() - days * 86400
        activities, totals = [], {}
        for summary in self.cache.summaries():
            try:
                start = datetime.fromisoformat(summary["start_date"].replace("Z", "+00:00")).timestamp()
            except (KeyError, ValueError):
                continue
            if start < cutoff:
                continue
            base = f"/activities/{summary['id']}"
            detail = self.cache.get(base)
            data = detail["data"] or summary
            sport = data.get("sport_type", data.get("type", "Unknown"))
            total = totals.setdefault(sport, {"activity_count": 0, "distance_m": None, "moving_seconds": None,
                                             "elapsed_seconds": None, "elevation_m": None, "missing_fields": {}})
            total["activity_count"] += 1
            for field, source in (("distance_m", "distance"), ("moving_seconds", "moving_time"),
                                  ("elapsed_seconds", "elapsed_time"), ("elevation_m", "total_elevation_gain")):
                value = data.get(source)
                if isinstance(value, (int, float)):
                    total[field] = (total[field] or 0) + value
                else:
                    total["missing_fields"][source] = total["missing_fields"].get(source, 0) + 1
            speed = data.get("average_speed")
            stream = self.cache.get(base + "/streams")
            if not include_streams and isinstance(stream["data"], dict):
                stream = {**stream, "data": {k: {**{m: v for m, v in s.items() if m != "data"},
                                                       "sample_count": len(s.get("data", []))}
                                                for k, s in stream["data"].items()},
                          "note": "Full cached samples available through streams command or review --include-streams."}
            activities.append({"summary": summary, "detail": detail,
                               "laps": self.cache.get(base + "/laps"), "zones": self.cache.get(base + "/zones"),
                               "streams": stream,
                               "metric": {"distance_km": data["distance"] / 1000 if data.get("distance") is not None else None,
                                          "average_pace_seconds_per_km": 1000 / speed if speed and speed > 0 else None},
                               "missing_measurements": [k for k in ("average_heartrate", "average_watts", "perceived_exertion") if data.get(k) is None]})
        activities.sort(key=lambda a: a["summary"].get("start_date", ""))
        return {"generated_at": utc_now(), "window_days": days, "source": "local Strava cache; run sync before coaching",
                "totals_by_strava_sport_type": totals, "activities": activities, "coverage": self.cache.coverage(),
                "interpretation": "Totals include fetched private activities. Generic workout types require contextual interpretation. Missing metrics and subjective recovery remain unknown."}


def epoch(value):
    try:
        return int(value)
    except ValueError:
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            return int(parsed.replace(tzinfo=UTC).timestamp() if parsed.tzinfo is None else parsed.timestamp())
        except ValueError:
            raise argparse.ArgumentTypeError("Use an epoch timestamp or ISO date/time (naive values mean UTC).") from None


def positive(value):
    number = int(value)
    if number <= 0:
        raise argparse.ArgumentTypeError("Must be greater than zero.")
    return number


def parser():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    p.add_argument("--data-dir", type=Path, default=DEFAULT_DATA)
    sub = p.add_subparsers(dest="command", required=True)
    auth = sub.add_parser("auth")
    auth.add_argument("--manual", action="store_true")
    auth.add_argument("--no-browser", action="store_true")
    auth.add_argument("--timeout", type=positive, default=180)
    sub.add_parser("status")
    sub.add_parser("logout")
    athlete = sub.add_parser("athlete")
    athlete.add_argument("--cached", action="store_true")
    listing = sub.add_parser("activities")
    listing.add_argument("--after", type=epoch)
    listing.add_argument("--before", type=epoch)
    activity = sub.add_parser("activity")
    activity.add_argument("id", type=positive)
    activity.add_argument("--refresh", action="store_true")
    streams = sub.add_parser("streams")
    streams.add_argument("id", type=positive)
    streams.add_argument("--keys", default=",".join(STREAM_KEYS))
    streams.add_argument("--offset", type=int, default=0)
    streams.add_argument("--limit", type=positive, default=1000)
    streams.add_argument("--refresh", action="store_true")
    sync = sub.add_parser("sync")
    sync.add_argument("--days", type=positive, default=90)
    sync.add_argument("--no-history", action="store_true")
    sync.add_argument("--refresh-history", action="store_true")
    sync.add_argument("--refresh-streams", action="store_true")
    sync.add_argument("--max-requests", type=positive, default=80)
    sub.add_parser("best-efforts")
    review = sub.add_parser("review")
    review.add_argument("window", choices=("daily", "weekly", "trend"), default="weekly", nargs="?")
    review.add_argument("--days", type=positive)
    review.add_argument("--include-streams", action="store_true")
    return p


def main(argv=None):
    args = parser().parse_args(argv)
    os.umask(0o077)
    try:
        config = load_config(args.config)
        cache = Cache(args.data_dir)
        tokens = TokenManager(config, args.data_dir)
        client = StravaClient(tokens, cache)
        if args.command == "auth":
            result = authorize(config, tokens, manual=args.manual, timeout=args.timeout, no_browser=args.no_browser)
        elif args.command == "status":
            result = {"authorization": tokens.status(), "coverage": cache.coverage(), "rate_limits": cache.meta("rate", {})}
        elif args.command == "logout":
            tokens.logout()
            result = {"local_authorization_removed": True}
        elif args.command == "athlete":
            result = client.athlete(refresh=not args.cached)
        elif args.command == "activities":
            result = list(client.activities(after=args.after, before=args.before))
        elif args.command == "activity":
            result = client.activity(args.id, refresh=args.refresh)
        elif args.command == "streams":
            keys = args.keys.split(",")
            if args.offset < 0 or not set(keys) <= set(STREAM_KEYS):
                raise StravaError("Use a nonnegative offset and supported stream keys: " + ",".join(STREAM_KEYS))
            result = client.streams(args.id, refresh=args.refresh)
            if isinstance(result["data"], dict):
                result["data"] = {k: {**v, "data": v.get("data", [])[args.offset:args.offset + args.limit],
                                      "returned_offset": args.offset, "total_samples": len(v.get("data", []))}
                                  for k, v in result["data"].items() if k in keys}
        elif args.command == "sync":
            if args.no_history and args.refresh_history:
                raise StravaError("--no-history and --refresh-history cannot be combined.")
            result = client.sync(args.days, not args.no_history, args.refresh_history, args.refresh_streams, args.max_requests)
        elif args.command == "best-efforts":
            result = client.best_efforts()
        else:
            result = client.review(args.days or {"daily": 14, "weekly": 42, "trend": 90}[args.window], args.include_streams)
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return 3 if isinstance(result, dict) and result.get("paused") else 0
    except (StravaError, sqlite3.Error, OSError) as error:
        message = str(error) if isinstance(error, StravaError) else "Local storage or system operation failed; check file permissions."
        print(json.dumps({"error": message}), file=sys.stderr)
        return 3 if isinstance(error, Paused) else 1
    except (KeyboardInterrupt, EOFError):
        print("Stopped; saved credentials and completed sync work retained.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
