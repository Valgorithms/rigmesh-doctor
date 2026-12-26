# rigmesh-doctor

Self-healing diagnostic check framework, safe repair runner, and cross-OS system checks for `rigmesh` (Layer 3 library, PHP `^8.6`).

## Architecture

- Depends only on `valgorithms/rigmesh-protocol` and `valgorithms/rigmesh-env` (no transport, security, or ReactPHP runtime dependencies).
- Emits privacy-sanitized reports using `rigmesh.doctor.report.v1` and `rigmesh.doctor.fix.v1`.
- Distinguishes risk tiers: `none`, `safe`, `elevated`, and `manual`. Elevated fixes are skipped unless explicitly enabled with `allowElevated: true`.
- Uses injectable cross-OS adapters (`ProcessInspectorInterface`, `FilesystemInspectorInterface`, `PortProbeInterface`, `FirewallInspectorInterface`) for deterministic offline testing.

## Built-in Checks

1. `toolchains` (`manual`) — wraps `EnvDoctor` (`php`, `composer`, optional `python`).
2. `stale_locks` (`safe`) — inspects lock and session files with TOCTOU dead-PID guards, symlink rejection, exclusive-lock safety, and zero token exposure.
3. `vendor_mirrors` (`safe`) — detects missing/broken `vendor/valgorithms/*` mirrors and stale nested `components/*/vendor` directories with Windows reparse-point safety.
4. `native_binaries` (`safe` when sync callback supplied, else `manual`) — checks canonical helper binary paths and executable bits.
5. `port_bindings` (`manual`) — probes local loopback ports with `so_reuseaddr => false` on Windows and respects `expectedBoundPorts`.
6. `firewall_rules` (`elevated`) — read-only inspection of the three standard Windows rules or Linux `ufw`/`firewall-cmd`.
7. `state_integrity` (`manual`) — validates `identity.json`, `trust.json`, `desktop_prefs.json`, and `peers.json` without exposing secrets or widening scopes.
8. `audit_chain` (`manual`) — streaming SHA-256 hash-chain verification for `agent_audit.jsonl` (never truncates or rewrites).
9. `git_hygiene` (`manual`) — read-only `git --no-optional-locks` inspection of status, branch/HEAD, and submodules (never runs reset/clean/checkout).

## Testing

```sh
composer install --no-interaction --prefer-dist
composer test
```
