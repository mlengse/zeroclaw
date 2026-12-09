//! Zero-dependency OpenCode v1/v2 plugin auto-bootstrap and CLI session resume planner.
//!
//! Implements Constitution v1.5.0 Principle VIII (items 4–5):
//! - Idempotent, comment-preserving JSONC plugin registration (`tui.jsonc` `"plugin"` for v1
//!   and `cli.json` `"plugins"` for v2) without introducing external parser crates.
//! - Safe atomic file replacement, symlink resolution, multi-hard-link rejection, and
//!   V1 migration deferral when `cli.json` is absent alongside `tui.json` or `kv.json`.
//! - Validated CLI session-resume argv construction for `opencode --session <id>` and
//!   `agy --conversation <id>` in the original workspace/worktree directory.

use serde_json::{Value, json};
use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use tokio::io::AsyncWriteExt as _;
use zeroclaw_config::harness::HerdrHarnessConfig;

const TUI_PLUGIN_SPEC: &str = "./herdr-tui-session.js";
const CLI_PLUGIN_SPEC: &str = "./herdr-opencode";

const HERDR_AGENT_STATE_JS: &str = r#"// Auto-managed by ZeroClaw Herdr-Sulur harness (OpenCode v1/v2 IPC bridge)
import net from "node:net";

function resolveHerdrEndpoint(raw) {
  if (!raw) return null;
  if (process.platform === "win32") {
    const bare = raw.startsWith("\\\\.\\pipe\\") ? raw.slice("\\\\.\\pipe\\".length) : raw;
    return "\\\\.\\pipe\\" + bare;
  }
  return raw;
}

export function sendHerdrFrame(method, params) {
  if (process.env.HERDR_IPC_ENABLED !== "1") return;
  const endpoint = resolveHerdrEndpoint(process.env.HERDR_SOCKET_PATH);
  if (!endpoint) return;
  const payload = JSON.stringify({
    id: `herdr:opencode:${Date.now()}`,
    method,
    params: { pane_id: process.env.HERDR_PANE_ID || "", source: "herdr:opencode", ...params },
  }) + "\n";
  const sock = net.createConnection(endpoint, () => {
    sock.write(payload);
    sock.end();
  });
  sock.on("error", () => {});
}
"#;

const HERDR_TUI_SESSION_JS: &str = r#"// Auto-managed by ZeroClaw Herdr-Sulur harness (OpenCode v1 TUI session reporter)
import { sendHerdrFrame } from "./herdr-agent-state.js";

export default function HerdrTuiSessionPlugin() {
  return {
    event: async ({ event }) => {
      if (event?.type === "session.created" || event?.type === "session.updated") {
        const sid = event?.properties?.info?.id;
        if (sid) sendHerdrFrame("pane.report_agent_session", { agent: "opencode", agent_session_id: sid });
      } else if (event?.type === "permission.asked") {
        sendHerdrFrame("pane.report_agent", { agent: "opencode", state: "blocked", detail: event?.properties?.title || "Approval requested" });
      } else if (event?.type === "session.idle") {
        sendHerdrFrame("pane.report_agent", { agent: "opencode", state: "idle" });
      } else if (event?.type === "session.status") {
        sendHerdrFrame("pane.report_agent", { agent: "opencode", state: "working" });
      }
    },
  };
}
"#;

const HERDR_OPENCODE_TUI_JS: &str = r#"// Auto-managed by ZeroClaw Herdr-Sulur harness (OpenCode v2 CLI plugin)
import { sendHerdrFrame } from "../herdr-agent-state.js";

export default {
  id: "herdr-opencode",
  tui(api) {
    api?.lifecycle?.on?.("session.selected", (info) => {
      if (info?.id) sendHerdrFrame("pane.report_agent_session", { agent: "opencode", agent_session_id: info.id });
    });
  },
};
"#;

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

impl PluginBootstrapTarget {
    /// Resolve OpenCode config and state directories from [`HerdrHarnessConfig`] overrides
    /// or standard environment variables (`OPENCODE_CONFIG_DIR`, `XDG_CONFIG_HOME`, `XDG_STATE_HOME`, `HOME`/`USERPROFILE`).
    #[must_use]
    pub fn resolve(config: &HerdrHarnessConfig) -> Self {
        let home = env::var_os("HOME")
            .or_else(|| env::var_os("USERPROFILE"))
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."));

        let config_dir = config
            .opencode_config_dir
            .clone()
            .or_else(|| env::var_os("OPENCODE_CONFIG_DIR").map(PathBuf::from))
            .or_else(|| env::var_os("XDG_CONFIG_HOME").map(|p| PathBuf::from(p).join("opencode")))
            .unwrap_or_else(|| home.join(".config").join("opencode"));

        let state_dir = config
            .opencode_state_dir
            .clone()
            .or_else(|| env::var_os("XDG_STATE_HOME").map(|p| PathBuf::from(p).join("opencode")))
            .unwrap_or_else(|| home.join(".local").join("state").join("opencode"));

        Self {
            config_dir,
            state_dir,
        }
    }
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

impl SessionResumePlan {
    /// Build a validated [`SessionResumePlan`] for `"opencode"` or `"agy"`, returning `None`
    /// (falling back to a fresh session) if `agent_session_id` is absent/invalid or `agent` is unsupported.
    #[must_use]
    pub fn build(
        agent: &str,
        agent_session_id: Option<&str>,
        worktree_path: &Path,
    ) -> Option<Self> {
        let raw_id = agent_session_id?;
        let valid_id = crate::detector::validate_agent_session_id(raw_id).ok()?;
        let canonical = agent.trim().to_ascii_lowercase();
        let argv = match canonical.as_str() {
            "opencode" => vec![
                "opencode".to_string(),
                "--session".to_string(),
                valid_id.to_string(),
            ],
            "agy" => vec![
                "agy".to_string(),
                "--conversation".to_string(),
                valid_id.to_string(),
            ],
            _ => return None,
        };
        Some(Self {
            agent: canonical,
            session_id: valid_id.to_string(),
            worktree_path: worktree_path.to_path_buf(),
            argv,
        })
    }
}

const AGY_HERDR_SHIM_MJS: &str = r#"// Auto-managed by ZeroClaw Herdr-Sulur harness (standalone HERDR_BIN_PATH shim for agy)
import net from "node:net";

const args = process.argv.slice(2);
if (args[0] === "pane" && args[1] === "report-agent-session") {
  const paneId = args[2] || process.env.HERDR_PANE_ID || "";
  let agent = "agy";
  let agentSessionId = "";
  for (let i = 3; i < args.length; i++) {
    if (args[i] === "--agent" && args[i + 1]) agent = args[++i];
    else if (args[i] === "--agent-session-id" && args[i + 1]) agentSessionId = args[++i];
  }
  const rawSock = process.env.HERDR_SOCKET_PATH || "";
  if (rawSock && agentSessionId) {
    const endpoint = process.platform === "win32" && !rawSock.startsWith("\\\\.\\pipe\\")
      ? "\\\\.\\pipe\\" + rawSock
      : rawSock;
    const frame = JSON.stringify({
      id: `herdr:${agent}:${Date.now()}`,
      method: "pane.report_agent_session",
      params: {
        pane_id: paneId,
        source: `herdr:${agent}`,
        agent,
        agent_session_id: agentSessionId,
        session_start_source: "shim",
      },
    }) + "\n";
    const sock = net.createConnection(endpoint, () => {
      sock.write(frame);
      sock.end();
    });
    sock.on("error", () => {});
  }
}
"#;

/// Materialize a standalone `HERDR_BIN_PATH` shim in `shim_dir` for `agy` session reporting
/// without requiring an external `herdr` binary on `PATH`.
///
/// # Errors
/// Returns [`crate::HarnessError::Io`] if writing the shim script fails.
pub fn ensure_agy_herdr_shim(shim_dir: &Path) -> crate::HarnessResult<PathBuf> {
    fs::create_dir_all(shim_dir).map_err(|source| crate::HarnessError::Io {
        path: shim_dir.to_path_buf(),
        source,
    })?;

    let script_path = shim_dir.join("herdr-shim.mjs");
    atomic_write_bytes(&script_path, AGY_HERDR_SHIM_MJS.as_bytes()).map_err(|reason| {
        crate::HarnessError::Io {
            path: script_path.clone(),
            source: std::io::Error::other(reason),
        }
    })?;

    #[cfg(windows)]
    {
        let cmd_path = shim_dir.join("herdr.cmd");
        let body = format!("@echo off\r\nnode \"{}\" %*\r\n", script_path.display());
        atomic_write_bytes(&cmd_path, body.as_bytes()).map_err(|reason| {
            crate::HarnessError::Io {
                path: cmd_path.clone(),
                source: std::io::Error::other(reason),
            }
        })?;
        Ok(cmd_path)
    }

    #[cfg(not(windows))]
    {
        let bin_path = shim_dir.join("herdr");
        let body = format!("#!/usr/bin/env node\n{AGY_HERDR_SHIM_MJS}");
        atomic_write_bytes(&bin_path, body.as_bytes()).map_err(|reason| {
            crate::HarnessError::Io {
                path: bin_path.clone(),
                source: std::io::Error::other(reason),
            }
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = fs::metadata(&bin_path)
                .map_err(|source| crate::HarnessError::Io {
                    path: bin_path.clone(),
                    source,
                })?
                .permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&bin_path, perms).map_err(|source| crate::HarnessError::Io {
                path: bin_path.clone(),
                source,
            })?;
        }
        Ok(bin_path)
    }
}

/// Dispatch `pane report-agent-session <pane_id> --agent <agent> --agent-session-id <id>`
/// directly over `socket_endpoint` (normalizing Windows `\\.\pipe\` prefixes).
///
/// # Errors
/// Returns [`crate::HarnessError::Wire`] on invalid arguments/session ID or
/// [`crate::HarnessError::Io`] if connecting or writing to `socket_endpoint` fails.
pub async fn dispatch_herdr_shim_args(
    args: &[&str],
    socket_endpoint: &str,
) -> crate::HarnessResult<()> {
    if args.len() < 3 || args[0] != "pane" || args[1] != "report-agent-session" {
        return Err(crate::HarnessError::Wire {
            reason: "expected `pane report-agent-session <pane_id> ...`".to_string(),
        });
    }
    let pane_id = args[2];
    let mut agent = "agy";
    let mut agent_session_id: Option<&str> = None;
    let mut idx = 3;
    while idx < args.len() {
        match args[idx] {
            "--agent" if idx + 1 < args.len() => {
                agent = args[idx + 1];
                idx += 2;
            }
            "--agent-session-id" if idx + 1 < args.len() => {
                agent_session_id = Some(args[idx + 1]);
                idx += 2;
            }
            _ => idx += 1,
        }
    }

    let raw_id = agent_session_id.ok_or_else(|| crate::HarnessError::Wire {
        reason: "missing --agent-session-id".to_string(),
    })?;
    let valid_id = crate::detector::validate_agent_session_id(raw_id)
        .map_err(|reason| crate::HarnessError::Wire { reason })?;

    let frame = json!({
        "id": format!("herdr:{agent}:shim"),
        "method": "pane.report_agent_session",
        "params": {
            "pane_id": pane_id,
            "source": format!("herdr:{agent}"),
            "agent": agent,
            "agent_session_id": valid_id,
            "session_start_source": "shim",
        }
    });
    let mut payload = serde_json::to_vec(&frame).map_err(|err| crate::HarnessError::Wire {
        reason: err.to_string(),
    })?;
    payload.push(b'\n');

    write_ndjson_to_ipc_endpoint(socket_endpoint, &payload).await
}

async fn write_ndjson_to_ipc_endpoint(endpoint: &str, payload: &[u8]) -> crate::HarnessResult<()> {
    #[cfg(windows)]
    {
        let bare = endpoint.strip_prefix(r"\\.\pipe\").unwrap_or(endpoint);
        let pipe_path = format!(r"\\.\pipe\{bare}");
        let mut client = loop {
            match tokio::net::windows::named_pipe::ClientOptions::new().open(&pipe_path) {
                Ok(c) => break c,
                Err(err) if err.raw_os_error() == Some(231) => {
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
                Err(source) => {
                    return Err(crate::HarnessError::Io {
                        path: PathBuf::from(&pipe_path),
                        source,
                    });
                }
            }
        };
        client
            .write_all(payload)
            .await
            .map_err(|source| crate::HarnessError::Io {
                path: PathBuf::from(&pipe_path),
                source,
            })?;
        client
            .flush()
            .await
            .map_err(|source| crate::HarnessError::Io {
                path: PathBuf::from(&pipe_path),
                source,
            })?;
        Ok(())
    }

    #[cfg(unix)]
    {
        let mut stream = tokio::net::UnixStream::connect(endpoint)
            .await
            .map_err(|source| crate::HarnessError::Io {
                path: PathBuf::from(endpoint),
                source,
            })?;
        stream
            .write_all(payload)
            .await
            .map_err(|source| crate::HarnessError::Io {
                path: PathBuf::from(endpoint),
                source,
            })?;
        stream
            .flush()
            .await
            .map_err(|source| crate::HarnessError::Io {
                path: PathBuf::from(endpoint),
                source,
            })?;
        Ok(())
    }
}

/// Resolve OpenCode directories from `config` and run idempotent v1/v2 plugin bootstrap.
#[must_use]
pub fn ensure_opencode_plugin_bootstrap(config: &HerdrHarnessConfig) -> BootstrapOutcome {
    let target = PluginBootstrapTarget::resolve(config);
    bootstrap_opencode_plugins(&target, config)
}

/// Idempotently install and register OpenCode v1 (`tui.jsonc`) and v2 (`cli.json`) plugins
/// into `target`, returning [`BootstrapOutcome::FallbackRegex`] on disabled config or non-fatal error.
#[must_use]
pub fn bootstrap_opencode_plugins(
    target: &PluginBootstrapTarget,
    config: &HerdrHarnessConfig,
) -> BootstrapOutcome {
    if !config.auto_install_opencode_plugin {
        return BootstrapOutcome::FallbackRegex {
            reason: "auto_install_opencode_plugin is disabled".to_string(),
        };
    }

    match try_bootstrap_opencode_plugins(target) {
        Ok(outcome) => outcome,
        Err(reason) => BootstrapOutcome::FallbackRegex { reason },
    }
}

fn try_bootstrap_opencode_plugins(
    target: &PluginBootstrapTarget,
) -> Result<BootstrapOutcome, String> {
    let tui_jsonc_path = target.config_dir.join("tui.jsonc");
    let cli_json_path = target.config_dir.join("cli.json");

    // Defer creating `cli.json` if V1 migration artifacts (`tui.json` or `kv.json`) are present.
    if !cli_json_path.exists() {
        let mut pending_sources = Vec::new();
        let legacy_tui = target.config_dir.join("tui.json");
        if legacy_tui.exists() {
            pending_sources.push(legacy_tui);
        }
        let kv_json = target.state_dir.join("kv.json");
        if kv_json.exists() {
            pending_sources.push(kv_json);
        }
        if !pending_sources.is_empty() {
            return Ok(BootstrapOutcome::DeferredV1Migration { pending_sources });
        }
    }

    // Validate safety (symlink resolution & hard-link count == 1) on all existing targets before writing anything.
    let resolved_tui = resolve_and_validate_target(&tui_jsonc_path)?;
    let resolved_cli = resolve_and_validate_target(&cli_json_path)?;

    fs::create_dir_all(&target.config_dir)
        .map_err(|e| format!("failed creating {}: {e}", target.config_dir.display()))?;
    let plugin_pkg_dir = target.config_dir.join("herdr-opencode");
    fs::create_dir_all(&plugin_pkg_dir)
        .map_err(|e| format!("failed creating {}: {e}", plugin_pkg_dir.display()))?;

    let tui_changed = ensure_jsonc_plugin_registered(&resolved_tui, "plugin", TUI_PLUGIN_SPEC)?;
    let cli_changed = ensure_jsonc_plugin_registered(&resolved_cli, "plugins", CLI_PLUGIN_SPEC)?;

    // Write lightweight JS plugin assets atomically.
    atomic_write_bytes(
        &target.config_dir.join("herdr-agent-state.js"),
        HERDR_AGENT_STATE_JS.as_bytes(),
    )?;
    atomic_write_bytes(
        &target.config_dir.join("herdr-tui-session.js"),
        HERDR_TUI_SESSION_JS.as_bytes(),
    )?;
    atomic_write_bytes(
        &plugin_pkg_dir.join("tui.js"),
        HERDR_OPENCODE_TUI_JS.as_bytes(),
    )?;

    if !tui_changed && !cli_changed {
        return Ok(BootstrapOutcome::AlreadyConfigured);
    }

    Ok(BootstrapOutcome::Installed {
        tui_config: tui_changed.then_some(tui_jsonc_path),
        cli_config: cli_changed.then_some(cli_json_path),
    })
}

fn resolve_and_validate_target(path: &Path) -> Result<PathBuf, String> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(path.to_path_buf()),
        Err(e) => return Err(format!("stat failed for {}: {e}", path.display())),
    };

    let resolved = if meta.file_type().is_symlink() {
        fs::canonicalize(path)
            .map_err(|e| format!("failed resolving symlink {}: {e}", path.display()))?
    } else {
        path.to_path_buf()
    };

    let target_meta = fs::metadata(&resolved)
        .map_err(|e| format!("metadata failed for {}: {e}", resolved.display()))?;
    if !target_meta.is_file() {
        return Err(format!(
            "target {} is not a regular file",
            resolved.display()
        ));
    }

    if hard_link_count(&resolved, &target_meta)? > 1 {
        return Err(format!(
            "refusing to modify multi-hard-linked file {}",
            resolved.display()
        ));
    }

    Ok(resolved)
}

#[cfg(unix)]
fn hard_link_count(_path: &Path, meta: &fs::Metadata) -> Result<u64, String> {
    use std::os::unix::fs::MetadataExt;
    Ok(meta.nlink())
}

#[cfg(windows)]
fn hard_link_count(path: &Path, _meta: &fs::Metadata) -> Result<u64, String> {
    use std::os::windows::io::AsRawHandle;

    #[repr(C)]
    #[derive(Default)]
    struct FileTime {
        low: u32,
        high: u32,
    }

    #[repr(C)]
    #[derive(Default)]
    struct ByHandleFileInformation {
        file_attributes: u32,
        creation_time: FileTime,
        last_access_time: FileTime,
        last_write_time: FileTime,
        volume_serial_number: u32,
        file_size_high: u32,
        file_size_low: u32,
        number_of_links: u32,
        file_index_high: u32,
        file_index_low: u32,
    }

    unsafe extern "system" {
        fn GetFileInformationByHandle(
            h_file: *mut core::ffi::c_void,
            lp_file_information: *mut ByHandleFileInformation,
        ) -> i32;
    }

    let file =
        fs::File::open(path).map_err(|e| format!("open failed for {}: {e}", path.display()))?;
    let mut info = ByHandleFileInformation::default();
    // SAFETY: `file.as_raw_handle()` is a valid open handle and `info` is stack-allocated.
    let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle(), &raw mut info) };
    if ok == 0 {
        return Err(format!(
            "GetFileInformationByHandle failed for {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        ));
    }
    Ok(u64::from(info.number_of_links))
}

#[cfg(not(any(unix, windows)))]
fn hard_link_count(_path: &Path, _meta: &fs::Metadata) -> Result<u64, String> {
    Ok(1)
}

fn ensure_jsonc_plugin_registered(
    path: &Path,
    array_key: &str,
    plugin_spec: &str,
) -> Result<bool, String> {
    if !path.exists() {
        let fresh = format!("{{\n  \"{array_key}\": [\n    \"{plugin_spec}\"\n  ]\n}}\n");
        atomic_write_bytes(path, fresh.as_bytes())?;
        return Ok(true);
    }

    let raw =
        fs::read_to_string(path).map_err(|e| format!("failed reading {}: {e}", path.display()))?;
    let cleaned = strip_jsonc_comments_and_trailing_commas(&raw);
    let parsed: Value = serde_json::from_str(&cleaned)
        .map_err(|e| format!("invalid JSONC in {}: {e}", path.display()))?;
    let obj = parsed
        .as_object()
        .ok_or_else(|| format!("root of {} must be a JSON object", path.display()))?;

    if let Some(existing_arr) = obj.get(array_key) {
        let arr = existing_arr
            .as_array()
            .ok_or_else(|| format!("`{array_key}` in {} must be an array", path.display()))?;
        if array_contains_plugin(arr, plugin_spec) {
            return Ok(false);
        }
    }

    let updated = insert_plugin_into_jsonc(&raw, array_key, plugin_spec)?;
    atomic_write_bytes(path, updated.as_bytes())?;
    Ok(true)
}

fn array_contains_plugin(arr: &[Value], plugin_spec: &str) -> bool {
    arr.iter().any(|entry| match entry {
        Value::String(s) => s == plugin_spec,
        Value::Object(map) => map.get("package").and_then(Value::as_str) == Some(plugin_spec),
        Value::Array(tuple) => tuple.first().and_then(Value::as_str) == Some(plugin_spec),
        _ => false,
    })
}

fn strip_jsonc_comments_and_trailing_commas(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut no_comments = String::with_capacity(input.len());
    let mut i = 0;
    let mut in_string = false;
    let mut escape = false;

    while i < bytes.len() {
        if in_string {
            let ch = input[i..].chars().next().unwrap_or('\0');
            no_comments.push(ch);
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == '"' {
                in_string = false;
            }
            i += ch.len_utf8();
            continue;
        }

        if bytes[i] == b'"' {
            in_string = true;
            no_comments.push('"');
            i += 1;
            continue;
        }
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                if bytes[i] == b'\n' {
                    no_comments.push('\n');
                }
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        let ch = input[i..].chars().next().unwrap_or('\0');
        no_comments.push(ch);
        i += ch.len_utf8();
    }

    // Strip trailing commas before `]` or `}` outside strings.
    let nc_bytes = no_comments.as_bytes();
    let mut out = String::with_capacity(no_comments.len());
    let mut j = 0;
    in_string = false;
    escape = false;
    while j < nc_bytes.len() {
        if in_string {
            let ch = no_comments[j..].chars().next().unwrap_or('\0');
            out.push(ch);
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == '"' {
                in_string = false;
            }
            j += ch.len_utf8();
            continue;
        }
        if nc_bytes[j] == b'"' {
            in_string = true;
            out.push('"');
            j += 1;
            continue;
        }
        if nc_bytes[j] == b',' {
            let mut k = j + 1;
            while k < nc_bytes.len() && nc_bytes[k].is_ascii_whitespace() {
                k += 1;
            }
            if k < nc_bytes.len() && (nc_bytes[k] == b']' || nc_bytes[k] == b'}') {
                j += 1;
                continue;
            }
        }
        let ch = no_comments[j..].chars().next().unwrap_or('\0');
        out.push(ch);
        j += ch.len_utf8();
    }
    out
}

fn insert_plugin_into_jsonc(
    raw: &str,
    array_key: &str,
    plugin_spec: &str,
) -> Result<String, String> {
    if let Some((open_bracket, close_bracket)) = find_top_level_array_bounds(raw, array_key) {
        return Ok(insert_into_array_span(
            raw,
            open_bracket,
            close_bracket,
            plugin_spec,
        ));
    }

    let close_brace = find_root_closing_brace(raw)
        .ok_or_else(|| "could not locate root closing brace in JSONC".to_string())?;
    let last_sig = prev_significant_byte(raw, close_brace);
    let mut out = String::with_capacity(raw.len() + array_key.len() + plugin_spec.len() + 32);
    let insert_at = line_start_offset(raw, close_brace);

    if let Some(pos) = last_sig {
        if raw.as_bytes()[pos] == b'{' {
            out.push_str(&raw[..insert_at]);
            out.push_str(&format!(
                "  \"{array_key}\": [\n    \"{plugin_spec}\"\n  ]\n"
            ));
            out.push_str(&raw[insert_at..]);
        } else if raw.as_bytes()[pos] == b',' {
            out.push_str(&raw[..insert_at]);
            out.push_str(&format!(
                "  \"{array_key}\": [\n    \"{plugin_spec}\"\n  ],\n"
            ));
            out.push_str(&raw[insert_at..]);
        } else {
            out.push_str(&raw[..=pos]);
            out.push(',');
            out.push_str(&raw[pos + 1..insert_at]);
            out.push_str(&format!(
                "  \"{array_key}\": [\n    \"{plugin_spec}\"\n  ]\n"
            ));
            out.push_str(&raw[insert_at..]);
        }
        return Ok(out);
    }

    Err("empty JSONC document".to_string())
}

fn insert_into_array_span(
    raw: &str,
    open_bracket: usize,
    close_bracket: usize,
    plugin_spec: &str,
) -> String {
    let last_sig = prev_significant_byte(raw, close_bracket);
    let line_start = line_start_offset(raw, close_bracket);
    let indent = detect_line_indent(raw, open_bracket);
    let item_indent = format!("{indent}  ");
    let multiline = raw[open_bracket..close_bracket].contains('\n');

    let mut out = String::with_capacity(raw.len() + plugin_spec.len() + 24);
    match last_sig {
        Some(pos) if pos == open_bracket => {
            if multiline {
                out.push_str(&raw[..line_start]);
                out.push_str(&format!("{item_indent}\"{plugin_spec}\"\n"));
                out.push_str(&raw[line_start..]);
            } else {
                out.push_str(&raw[..close_bracket]);
                out.push_str(&format!("\"{plugin_spec}\""));
                out.push_str(&raw[close_bracket..]);
            }
        }
        Some(pos) if raw.as_bytes()[pos] == b',' => {
            if multiline {
                out.push_str(&raw[..line_start]);
                out.push_str(&format!("{item_indent}\"{plugin_spec}\",\n"));
                out.push_str(&raw[line_start..]);
            } else {
                out.push_str(&raw[..close_bracket]);
                out.push_str(&format!(" \"{plugin_spec}\""));
                out.push_str(&raw[close_bracket..]);
            }
        }
        Some(pos) => {
            if multiline {
                out.push_str(&raw[..=pos]);
                out.push(',');
                out.push_str(&raw[pos + 1..line_start]);
                out.push_str(&format!("{item_indent}\"{plugin_spec}\"\n"));
                out.push_str(&raw[line_start..]);
            } else {
                out.push_str(&raw[..=pos]);
                out.push_str(&format!(", \"{plugin_spec}\""));
                out.push_str(&raw[pos + 1..]);
            }
        }
        None => {
            out.push_str(raw);
        }
    }
    out
}

fn find_top_level_array_bounds(raw: &str, key: &str) -> Option<(usize, usize)> {
    let bytes = raw.as_bytes();
    let mut i = 0;
    let mut depth = 0_usize;

    while i < bytes.len() {
        if let Some(next) = skip_comment(bytes, i) {
            i = next;
            continue;
        }
        match bytes[i] {
            b'"' => {
                let (end, content) = read_json_string(raw, i)?;
                if depth == 1 && content == key {
                    let mut j = skip_ws_and_comments(bytes, end);
                    if j < bytes.len() && bytes[j] == b':' {
                        j = skip_ws_and_comments(bytes, j + 1);
                        if j < bytes.len() && bytes[j] == b'[' {
                            let close = find_matching_bracket(bytes, j)?;
                            return Some((j, close));
                        }
                    }
                }
                i = end;
            }
            b'{' | b'[' => {
                depth += 1;
                i += 1;
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
                i += 1;
            }
            _ => i += 1,
        }
    }
    None
}

fn find_root_closing_brace(raw: &str) -> Option<usize> {
    let bytes = raw.as_bytes();
    let mut i = 0;
    let mut depth = 0_usize;
    while i < bytes.len() {
        if let Some(next) = skip_comment(bytes, i) {
            i = next;
            continue;
        }
        match bytes[i] {
            b'"' => {
                let (end, _) = read_json_string(raw, i)?;
                i = end;
            }
            b'{' => {
                depth += 1;
                i += 1;
            }
            b'}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(i);
                }
                i += 1;
            }
            _ => i += 1,
        }
    }
    None
}

fn find_matching_bracket(bytes: &[u8], open_idx: usize) -> Option<usize> {
    let mut i = open_idx + 1;
    let mut depth = 1_usize;
    let mut in_string = false;
    let mut escape = false;
    while i < bytes.len() {
        if in_string {
            if escape {
                escape = false;
            } else if bytes[i] == b'\\' {
                escape = true;
            } else if bytes[i] == b'"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        if let Some(next) = skip_comment(bytes, i) {
            i = next;
            continue;
        }
        match bytes[i] {
            b'"' => in_string = true,
            b'[' => depth += 1,
            b']' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn read_json_string(raw: &str, start_quote: usize) -> Option<(usize, String)> {
    let bytes = raw.as_bytes();
    let mut i = start_quote + 1;
    let mut escape = false;
    while i < bytes.len() {
        if escape {
            escape = false;
            i += 1;
            continue;
        }
        if bytes[i] == b'\\' {
            escape = true;
            i += 1;
            continue;
        }
        if bytes[i] == b'"' {
            let slice = &raw[start_quote + 1..i];
            return Some((i + 1, slice.to_string()));
        }
        i += 1;
    }
    None
}

fn skip_comment(bytes: &[u8], i: usize) -> Option<usize> {
    if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
        let mut k = i + 2;
        while k < bytes.len() && bytes[k] != b'\n' {
            k += 1;
        }
        return Some(k);
    }
    if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
        let mut k = i + 2;
        while k + 1 < bytes.len() && !(bytes[k] == b'*' && bytes[k + 1] == b'/') {
            k += 1;
        }
        return Some((k + 2).min(bytes.len()));
    }
    None
}

fn skip_ws_and_comments(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() {
        if bytes[i].is_ascii_whitespace() {
            i += 1;
        } else if let Some(next) = skip_comment(bytes, i) {
            i = next;
        } else {
            break;
        }
    }
    i
}

fn prev_significant_byte(raw: &str, before_idx: usize) -> Option<usize> {
    let bytes = raw.as_bytes();
    let mut i = 0;
    let mut last = None;
    let mut in_string = false;
    let mut escape = false;
    while i < before_idx.min(bytes.len()) {
        if in_string {
            last = Some(i);
            if escape {
                escape = false;
            } else if bytes[i] == b'\\' {
                escape = true;
            } else if bytes[i] == b'"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        if let Some(next) = skip_comment(bytes, i) {
            i = next;
            continue;
        }
        if bytes[i] == b'"' {
            in_string = true;
            last = Some(i);
        } else if !bytes[i].is_ascii_whitespace() {
            last = Some(i);
        }
        i += 1;
    }
    last
}

fn line_start_offset(raw: &str, idx: usize) -> usize {
    raw[..idx].rfind('\n').map_or(0, |pos| pos + 1)
}

fn detect_line_indent(raw: &str, idx: usize) -> String {
    let start = line_start_offset(raw, idx);
    raw[start..idx]
        .chars()
        .take_while(|c| *c == ' ' || *c == '\t')
        .collect()
}

fn atomic_write_bytes(target: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = target
        .parent()
        .ok_or_else(|| format!("target {} has no parent directory", target.display()))?;
    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("plugin");
    let tmp_name = format!(
        ".{file_name}.{}.{}.tmp",
        std::process::id(),
        uuid::Uuid::now_v7()
    );
    let tmp_path = parent.join(tmp_name);

    let write_res = (|| -> std::io::Result<()> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp_path, target)?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "atomic write failed for {}: {err}",
            target.display()
        ));
    }
    Ok(())
}
