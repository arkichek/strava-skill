# Strava skill for Codex

Retrieve Strava activities, laps, splits, streams, athlete profiles, zones,
best efforts, and cached summaries with a read-only Python client for macOS.

## Install

Use a GitHub CLI version that supports `gh skill install`.

```sh
gh skill install arkichek/strava-skill strava --agent codex --scope user
```

To install manually, copy the entire [`skills/strava`](skills/strava) folder,
including `.gitignore`, to `~/.agents/skills/strava` for your user account or
`.agents/skills/strava` for a single project.

Follow [Set up and authorize](skills/strava/SKILL.md#set-up-and-authorize) to
install the dependency and connect your own account. Live AI use is subject
to Strava's API policy. [Strava API policy](https://www.strava.com/legal/api_policy)

## Test

From the checkout, run `python3 -m unittest discover -s skills/strava/tests -v`.
The tests use mocked Strava responses, synthetic credentials, and temporary
caches.

## License

[MIT](LICENSE)
