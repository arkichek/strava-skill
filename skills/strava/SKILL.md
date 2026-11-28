---
name: strava
description: Retrieve Strava activities, laps, splits, streams, athlete profiles, zones, best efforts, and cached reports with the bundled read-only macOS Python client. Use for authorized Strava data access, OAuth setup, and sync troubleshooting.
license: MIT
---

# Strava

Use the bundled `scripts/strava.py` from this installed skill directory with
`.venv/bin/python`. From another working directory, use quoted absolute paths
to both files. Default configuration and cache paths resolve from the client,
independently of the working directory.

Strava's API policy restricts AI use of REST API data, including cached and
derived data. Confirm that Strava has authorized the intended AI use before
retrieving or processing it in this skill. OAuth consent grants account access.
The standard policy limits cache retention to seven days and requires immediate
removal of resources found unavailable. The client does not expire the cache
automatically. Use it only where you can meet the applicable retention terms.
See [Strava's API policy](https://www.strava.com/legal/api_policy), especially
sections 5.3 and 6.2.

## Set up and authorize

Give first-time users these steps to run in Terminal from the installed skill
directory.

1. Create an API application in [Strava API settings](https://www.strava.com/settings/api).
   Set its Authorization Callback Domain to `localhost` and locate the Client
   ID and Client Secret. Strava currently requires a subscription to create
   an API app. [Strava setup guide](https://developers.strava.com/docs/getting-started/)
2. Create the virtual environment and install the dependency.

   ```sh
   python3 -m venv .venv
   .venv/bin/python -m pip install -r requirements.txt
   ```

3. Create the local configuration on first setup.

   ```sh
   cp -n scripts/strava_config.example.json scripts/strava_config.json
   chmod 600 scripts/strava_config.json
   ```

   Open `scripts/strava_config.json` in a local editor. Replace `YOUR_CLIENT_ID`
   with your numeric Client ID, keeping the JSON quotes, and `YOUR_CLIENT_SECRET`
   with your Client Secret. Keep the template's OAuth URLs, scopes, and
   `http://127.0.0.1:8765/callback` redirect. The skill's `.gitignore` covers
   the local configuration and `.strava/` cache. Keep credentials and OAuth
   callback URLs out of chat and Git.
4. Authorize in the browser and verify the connection.

   ```sh
   .venv/bin/python scripts/strava.py auth
   .venv/bin/python scripts/strava.py status
   ```

   Sign in to your own account and grant the requested read scopes, including
   private activities and profile access. The client exchanges the callback
   code and saves tokens in macOS Keychain. Verify that `status` reports
   `authorization.authorized: true`.

   If the browser callback cannot reach the local listener, run the following
   command. Open the printed URL, grant access, then paste the full localhost
   redirect URL into the hidden Terminal prompt.

   ```sh
   .venv/bin/python scripts/strava.py auth --manual --no-browser
   ```

## Check access

Use `status` to check authorization, scopes, expiry, sync coverage, and known
rate limits. This command does not refresh tokens. The next API request
refreshes an expired token automatically. Run `auth` again when credentials
are missing, required scopes were declined, or the client explicitly requires
reauthorization. If Keychain is locked or denied, resolve the access issue
before retrying.

Use `logout` to remove the local Keychain token at the user's request. Cached
data remains on disk. Use [Strava connected apps](https://www.strava.com/settings/apps)
to revoke access on Strava. Handle the cache separately under the applicable
retention and deletion requirements.

## Retrieve data

The following are arguments to `.venv/bin/python scripts/strava.py`.
Use `COMMAND --help` for the supported options.

| Request | Command | Behavior |
| --- | --- | --- |
| List activities | `activities --after 2025-01-01 --before 2025-02-01` | Live paginated activity list. Date filters without a timezone use UTC. |
| Inspect an activity | `activity ACTIVITY_ID` | Details, splits, best efforts, laps, and available zone distributions. Uses cached results if present. |
| Read activity streams | `streams ACTIVITY_ID --keys time,distance,heartrate,altitude --offset 0 --limit 1000` | Bounded slices of the selected streams. Offsets are sample indices. Uses cached results if present. |
| Read athlete information | `athlete` | Profile, configured zones, and public-only aggregate statistics. `athlete --cached` uses cached resources when available and can fetch missing ones. |
| Fetch recent data | `sync --no-history --days 14` | Refreshes a recent snapshot across sports. Choose the window needed for the request. |
| Review cached activities | `review daily`, `review weekly`, or `review trend` | Cache-only summaries for the last 14, 42, or 90 days. Override with `--days N`; use `--include-streams` if full samples are needed. |
| Find best efforts | `best-efforts` | Cache-only best efforts from running activities with retrieved details. Reports coverage and separates virtual and flagged results. |

Replace `ACTIVITY_ID` with a real numeric activity ID. Global `--config PATH`
and `--data-dir PATH` options precede the command when a different setup is
needed. Use `--refresh` with `activity` or `streams` to fetch an updated
resource. Read resource statuses, fetch times, and coverage before treating
cached results as current or complete. Missing data remains unknown.

Plain `sync` fetches a recent 90-day snapshot and starts or resumes historical
running detail collection. Use this broader workflow only where the intended
use and retention are authorized. `--refresh-history` rescans completed
historical coverage and `--refresh-streams` refreshes cached recent streams.
An unfinished snapshot keeps its original bounds and options. To prioritize a
recent refresh over an unfinished historical scan, use `--no-history`.

Exit code `3` means work paused. If the request budget was reached, rerun the
sync to resume while checkpoints are advancing. If Strava rate-limited the
request, wait until the reported retry time. Report incomplete coverage and
avoid interpreting cached best efforts as a complete lifetime record.
