//! Zero-dependency OpenCode v1/v2 plugin auto-bootstrap and CLI session resume planner.
//!
//! Implements Constitution v1.5.0 Principle VIII (items 4–5):
//! - Idempotent, comment-preserving JSONC plugin registration (`tui.jsonc` `"plugin"` for v1
//!   and `cli.json` `"plugins"` for v2) without introducing external parser crates.
//! - Safe atomic file replacement, symlink resolution, multi-hard-link rejection, and
//!   V1 migration deferral when `cli.json` is absent alongside `tui.json` or `kv.json`.
//! - Validated CLI session-resume argv construction for `opencode --session <id>` and
//!   `agy --conversation <id>` in the original workspace/worktree directory.

use std::path::PathBuf;

/// Resolved OpenCode configuration and state directory targets for plugin bootstrap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginBootstrapTarget {
    /// Target OpenCode configuration directory (`$OPENCODE_CONFIG_DIR`,
    /// `$XDG_CONFIG_HOME/opencode`, or `~/.config/opencode`).
    pub config_dir: PathBuf,
    /// Target OpenCode state directory (`$XDG_STATE_HOME/opencode` or
    /// `~/.local/state/opencode`), used for V1 `kv.json` migration checks.
    pub state_dir: PathBuf,
}

/// Outcome of an idempotent OpenCode v1/v2 plugin bootstrap attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BootstrapOutcome {
    /// Plugin assets were copied and registered in `tui.jsonc` (`"plugin"`) and/or
    /// `cli.json` (`"plugins"`).
    Installed {
        tui_config: Option<PathBuf>,
        cli_config: Option<PathBuf>,
    },
    /// Plugin specification was already present in target config array(s); no write performed.
    AlreadyConfigured,
    /// `cli.json` is absent while `tui.json` or `kv.json` exists; `cli.json` creation deferred.
    DeferredV1Migration { pending_sources: Vec<PathBuf> },
    /// `auto_install_opencode_plugin = false` or non-fatal bootstrap error;
    /// `HarnessStateMachine` (`CompiledAgentProfile` / `opencode.toml`) uses Tier-2 Regex.
    FallbackRegex { reason: String },
}

/// Validated CLI resume command plan for `One-Click Restart` / session recovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionResumePlan {
    /// Target agent identifier (`"opencode"` or `"agy"`).
    pub agent: String,
    /// Validated `agent_session_id` (`1..=256` chars, no control characters).
    pub session_id: String,
    /// Exact original workspace or git worktree path from `ManagedAgentSession`.
    pub worktree_path: PathBuf,
    /// Command-line argv (`["opencode", "--session", id]` or `["agy", "--conversation", id]`).
    pub argv: Vec<String>,
}
