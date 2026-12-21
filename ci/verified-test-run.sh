#!/usr/bin/env bash
# Print the green push run for this commit, or nothing if it hasn't passed.
# Use the workflow endpoint, not a check name that another workflow can reuse.
set -euo pipefail

gh api "repos/$GITHUB_REPOSITORY/actions/workflows/test.yml/runs?event=push&head_sha=$GITHUB_SHA&status=success&per_page=100" |
  jq -r --arg repo "$GITHUB_REPOSITORY" --arg sha "$GITHUB_SHA" '
    first(.workflow_runs[] | select(
      .head_repository.full_name == $repo and .head_sha == $sha and
      .path == ".github/workflows/test.yml" and .event == "push" and
      .status == "completed" and .conclusion == "success"
    ) | .html_url) // empty'
