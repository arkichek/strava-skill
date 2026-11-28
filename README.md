# Strava Agent Skill

Retrieve Strava activities, laps, splits, streams, athlete profiles, zones,
best efforts, and cached summaries with a read-only Python client for macOS.
The skill uses the [Agent Skills format](https://agentskills.io/specification)
and works with agents that can load skills and run local Python on macOS.

## Install

Use a GitHub CLI version that supports `gh skill install`. Choose the command
for your agent.

```sh
gh skill install arkichek/strava-skill strava --agent codex --scope user
gh skill install arkichek/strava-skill strava --agent claude-code --scope user
gh skill install arkichek/strava-skill strava --agent cursor --scope user
```

For other agents, see the [GitHub CLI's supported agents](https://cli.github.com/manual/gh_skill_install).
To install manually, copy the entire [`skills/strava`](skills/strava) folder,
including `.gitignore`, into your agent's skills directory.

Follow [Set up and authorize](skills/strava/SKILL.md#set-up-and-authorize) to
install the dependency and connect your own account. Live AI use is subject
to Strava's API policy. [Strava API policy](https://www.strava.com/legal/api_policy)

## Test

From the checkout, run `python3 -m unittest discover -s skills/strava/tests -v`.
The tests use mocked Strava responses, synthetic credentials, and temporary
caches.

## License

[MIT](LICENSE)
