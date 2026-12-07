# Changelog

All notable changes to the ZeroClaw fork (`herdr-sulur-harness`) will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

For upstream ZeroClaw v0.9.0 release notes, see [CHANGELOG-next.md](CHANGELOG-next.md).

## [Unreleased]

### Added

- **Herdr-Sulur Native Harness (`crates/zeroclaw-harness`, feature 040, T001–T020, T023–T029, T032):**
  - **Crate Scaffolding & Thin Core Isolation (`T001`–`T006`):** Added workspace crate `crates/zeroclaw-harness` behind feature flag `herdr-sulur-harness` with `[harness.sulur]` config schema (`zeroclaw-config/src/schema.rs`), declarative GUI-free agent-detection profiles (`distribution/agent-detection/opencode.toml`, `antigravity.toml`), and thin `<= 30`-line lifecycle hooks (`on_session_start`, `on_before_turn`, `on_after_turn`, `on_idle`) in `zeroclaw-runtime` via `zeroclaw-api` traits.
  - **Dependencies (`T002`):** Added `portable-pty = "0.9"` (`MIT`, actively maintained `wezterm` crate) for cross-platform Windows `ConPTY` and Unix `openpty` orchestration without importing `ghostty-vt` or graphical terminal crates, preserving `MIT OR Apache-2.0` licensing and `< 30 MB` idle RSS.
  - **Herdr Detector & Cross-Platform PTY Runner (`T007`–`T014`):** Implemented `AgentDetectionConfig` (dual-format `[[profiles]]` and single-profile Herdr TOML), bounded `AnsiStripRingBuffer` (`64` lines / `<= 256 KiB` cap), async `portable-pty` ConPTY/openpty runner, `HarnessSessionPhase` state machine, `HerdrAgentStatePlugin` Named Pipe / Unix Socket NDJSON listener, `IPC > Regex` two-channel arbitration with `PendingIdleConfirmation` (`100 ms` × `3`, `700 ms` cap, `3000 ms` startup grace), and contract/state-machine/PTY integration tests.
  - **Native `sulur-server` Wire Bridge & Lossless Spool (`T015`–`T020`, `T023`–`T025`):** Implemented `akar-json-v1` TCP loopback client (`4-byte` LE framing, `128 MiB` guard), `.daemon.json` `SidecarDescriptor` discovery & `ensure_daemon()` auto-spawn, lossless `LifecycleSpoolRecord` (`.spool.jsonl`, `4096` lines / `64 MiB` cap, deterministic SHA-256 `ingest_key`), `CrossToolHandoffPayload` RPCs, `SulurWireMemory` Pre-Turn `inject_context()` (`briefing` + 5-channel `multi_recall` + `handoff` within `BriefingBudgetConfig`), Post-Turn `record_turn()` with input sanitization & `.daemon.json` token/`HERDR_SOCKET_PATH` redaction, idle `maybe_trigger_dream()` + `wiki_sync`, and `sulur_wire_and_spool` integration tests.
  - **Discord Gateway Safeguard Approval & Session Commands (`T026`–`T029`):** Wired `AwaitingApproval` / `Exited` events to `Channel::request_approval_attributed_with_timeout` (with anti-double-submit guard, `900 s` timeout, and one-click **Restart Session**), thread-isolated `SessionRegistry` with `git worktree` lifecycle helpers, dynamic `"slash"`-tagged `/agent`, `/session`, and `/handoff` command routing without modifying `zeroclaw-channels`, and `discord_approval_and_sessions` integration tests.
  - **Verification (`T032`):** Verified `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --features herdr-sulur-harness -- -D warnings`, `cargo test -p zeroclaw-harness`, PR architecture & WIT checks, and `< 30 MB` idle RSS footprint.
