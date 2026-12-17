# Isolated Ephemeral CI Runner

Zero-trust, zero-retention build and verification runner triggered exclusively via encrypted `workflow_dispatch` envelopes.

## Security Model

- No source code, identifiers, domains, or fixtures exist in this repository.
- Triggers only on `workflow_dispatch` with an authenticated `CIENV1` encrypted payload (`DISPATCH_PAYLOAD_KEY`).
- All build, test, and deployment outputs are redirected to a `0600` log inside `RUNNER_TEMP`; public workflow logs emit only generic stage heartbeats and exit codes.
- GitHub artifacts, step summaries, debug tracing, and caches are disabled.
- Hydrated source and temporary logs are purged in an `always()` cleanup step.
