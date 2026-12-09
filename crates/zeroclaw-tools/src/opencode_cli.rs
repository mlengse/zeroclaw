use async_trait::async_trait;
use serde_json::json;
use std::sync::Arc;
use zeroclaw_api::tool::{Tool, ToolOutput, ToolResult};
use zeroclaw_config::policy::SecurityPolicy;
use zeroclaw_config::policy::ToolOperation;
use zeroclaw_config::schema::OpenCodeCliConfig;

use crate::coding_cli::{
    CodingCliCommand, CodingCliExecutionError, CodingCliExecutor, DirectCodingCliExecutor,
    add_coding_cli_env,
};

pub struct OpenCodeCliTool {
    security: Arc<SecurityPolicy>,
    config: OpenCodeCliConfig,
    executor: Arc<dyn CodingCliExecutor>,
    #[cfg(feature = "herdr-sulur-harness")]
    harness_registry: Option<Arc<zeroclaw_harness::discord_commands::SessionRegistry>>,
}

impl OpenCodeCliTool {
    /// Construct a standalone tool that executes directly on the host.
    ///
    /// Runtime registries should use `new_with_executor` so the configured
    /// runtime and sandbox own process execution.
    pub fn new(security: Arc<SecurityPolicy>, config: OpenCodeCliConfig) -> Self {
        Self::new_with_executor(security, config, DirectCodingCliExecutor::shared())
    }

    /// Construct the tool with an injected process executor.
    pub fn new_with_executor(
        security: Arc<SecurityPolicy>,
        config: OpenCodeCliConfig,
        executor: Arc<dyn CodingCliExecutor>,
    ) -> Self {
        Self {
            security,
            config,
            executor,
            #[cfg(feature = "herdr-sulur-harness")]
            harness_registry: None,
        }
    }

    /// Construct the tool with a [`zeroclaw_harness::discord_commands::SessionRegistry`]
    /// so managed `opencode` v2 and `agy` turns delegate to `PtySessionHandle`.
    #[cfg(feature = "herdr-sulur-harness")]
    pub fn new_with_harness(
        security: Arc<SecurityPolicy>,
        config: OpenCodeCliConfig,
        executor: Arc<dyn CodingCliExecutor>,
        registry: Arc<zeroclaw_harness::discord_commands::SessionRegistry>,
    ) -> Self {
        Self {
            security,
            config,
            executor,
            harness_registry: Some(registry),
        }
    }

    /// Returns `true` when this tool instance delegates turns to the Herdr-Sulur PTY harness.
    #[cfg(feature = "herdr-sulur-harness")]
    #[must_use]
    pub fn uses_harness_pty<T>(&self) -> bool {
        self.harness_registry.is_some()
    }

    #[cfg(feature = "herdr-sulur-harness")]
    async fn execute_via_harness_pty(
        &self,
        registry: &zeroclaw_harness::discord_commands::SessionRegistry,
        args: &serde_json::Value,
        prompt: &str,
        work_dir: std::path::PathBuf,
    ) -> anyhow::Result<ToolResult> {
        use std::collections::BTreeMap;
        use std::time::{Duration, SystemTime, UNIX_EPOCH};
        use zeroclaw_harness::detector::{AgentDetectionConfig, CompiledAgentProfile};
        use zeroclaw_harness::pty_runner::{
            HarnessSessionPhase, PtyEvent, PtySessionHandle, PtySessionState, PtySpawnConfig,
            SelectedAgentRuntime,
        };

        let runtime_id = match args.get("runtime").and_then(|v| v.as_str()) {
            Some("agy") => "agy",
            _ => "opencode",
        };
        let cli_args = if runtime_id == "agy" {
            vec![prompt.to_string()]
        } else {
            vec!["run".to_string(), prompt.to_string()]
        };
        let session_id = format!("opencode-cli-{}", uuid::Uuid::new_v4());
        let now_ms = u64::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis(),
        )
        .unwrap_or(u64::MAX);

        let initial_state = PtySessionState {
            session_id: session_id.clone(),
            channel_recipient: "opencode_cli".to_string(),
            selected_runtime: SelectedAgentRuntime::DeclarativeCli(runtime_id.to_string()),
            sulur_scope: "workspace".to_string(),
            workspace_path: work_dir.clone(),
            worktree_branch: None,
            pid: None,
            phase: HarnessSessionPhase::Idle,
            pending_idle: None,
            active_approval: None,
            agent_session_id: None,
            started_at_ms: now_ms,
            last_output_at_ms: now_ms,
            last_state_change_at_ms: now_ms,
        };
        registry.register_session(initial_state, None);

        let profile_toml = format!(
            "schema_version = 1\n\n[[profiles]]\nid = \"{runtime_id}\"\nversion = \"1.0.0\"\n"
        );
        let parsed: AgentDetectionConfig = toml::from_str(&profile_toml)
            .map_err(|e| anyhow::anyhow!("invalid harness profile TOML: {e}"))?;
        let raw_profile = parsed
            .profiles
            .into_iter()
            .next()
            .ok_or_else(|| anyhow::anyhow!("missing compiled profile for {runtime_id}"))?;
        let profile = CompiledAgentProfile::compile(raw_profile)
            .map_err(|e| anyhow::anyhow!("failed to compile harness profile: {e}"))?;

        let mut extra_env = BTreeMap::new();
        for key in &self.config.env_passthrough {
            if let Ok(val) = std::env::var(key) {
                extra_env.insert(key.clone(), val);
            }
        }

        let spawn_cfg = PtySpawnConfig {
            session_id: session_id.clone(),
            channel_recipient: "opencode_cli".to_string(),
            sulur_scope: "workspace".to_string(),
            workspace_path: work_dir,
            worktree_branch: None,
            program: runtime_id.to_string(),
            args: cli_args,
            extra_env,
            rows: 24,
            cols: 120,
            approval_timeout_secs: self.config.timeout_secs,
            profile,
        };

        let handle = match PtySessionHandle::spawn(spawn_cfg) {
            Ok(handle) => handle,
            Err(err) => {
                registry.update_phase(
                    &session_id,
                    HarnessSessionPhase::Terminated { exit_code: None },
                );
                return Ok(ToolResult {
                    success: false,
                    output: ToolOutput::default(),
                    error: Some(format!(
                        "Failed to spawn {runtime_id} via harness PTY: {err}"
                    )),
                });
            }
        };

        registry.register_session(handle.state_snapshot(), Some(handle.control_sender()));
        let mut events = handle.subscribe_events();
        let mut collected = String::new();
        let timeout = Duration::from_secs(self.config.timeout_secs.max(1));

        let exit_code = tokio::time::timeout(timeout, async {
            loop {
                match events.recv().await {
                    Ok(PtyEvent::OutputChunk { stripped_text, .. }) => {
                        if collected.len() < self.config.max_output_bytes {
                            collected.push_str(&stripped_text);
                        }
                    }
                    Ok(PtyEvent::PhaseChanged { to, .. }) => {
                        registry.update_phase(&session_id, to);
                    }
                    Ok(PtyEvent::SessionReported {
                        agent_session_id, ..
                    }) => {
                        registry.update_agent_session_id(&session_id, agent_session_id);
                    }
                    Ok(PtyEvent::Exited {
                        exit_code,
                        tail_excerpt,
                        ..
                    }) => {
                        if collected.is_empty() && !tail_excerpt.is_empty() {
                            collected = tail_excerpt;
                        }
                        registry.update_phase(
                            &session_id,
                            HarnessSessionPhase::Terminated { exit_code },
                        );
                        break Ok(exit_code);
                    }
                    Ok(PtyEvent::ApprovalRequested { .. }) => {}
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break Ok(None),
                }
            }
        })
        .await;

        match exit_code {
            Ok(Ok(code)) => {
                if collected.len() > self.config.max_output_bytes {
                    let mut b = self.config.max_output_bytes.min(collected.len());
                    while b > 0 && !collected.is_char_boundary(b) {
                        b -= 1;
                    }
                    collected.truncate(b);
                    collected.push_str("\n... [output truncated]");
                }
                Ok(ToolResult {
                    success: code == Some(0),
                    output: collected.into(),
                    error: if code == Some(0) {
                        None
                    } else {
                        Some(format!("{runtime_id} exited with code {code:?}"))
                    },
                })
            }
            Ok(Err(e)) => Err(e),
            Err(_) => {
                handle.shutdown();
                registry.update_phase(
                    &session_id,
                    HarnessSessionPhase::Terminated { exit_code: None },
                );
                Ok(ToolResult {
                    success: false,
                    output: ToolOutput::default(),
                    error: Some(format!(
                        "{runtime_id} harness PTY timed out after {}s",
                        self.config.timeout_secs
                    )),
                })
            }
        }
    }
}

#[async_trait]
impl Tool for OpenCodeCliTool {
    fn name(&self) -> &str {
        "opencode_cli"
    }

    fn description(&self) -> &str {
        "Delegate a coding task to OpenCode CLI (opencode run). Supports file editing and bash execution. Use for complex coding work that benefits from OpenCode's full agent loop."
    }

    fn parameters_schema(&self) -> serde_json::Value {
        json!({
            "type": "object",
            "properties": {
                "prompt": {
                    "type": "string",
                    "description": "The coding task to delegate to OpenCode"
                },
                "working_directory": {
                    "type": "string",
                    "description": "Working directory within the workspace (must be inside workspace_dir)"
                }
            },
            "required": ["prompt"]
        })
    }

    async fn execute(&self, args: serde_json::Value) -> anyhow::Result<ToolResult> {
        // Rate limiting is applied by the RateLimitedTool wrapper at
        // registration time (see zeroclaw-runtime::tools::mod).

        // The production wrapper owns accounting; the adapter owns authorization.
        if let Err(error) = self
            .security
            .authorize_tool_operation(ToolOperation::Act, "opencode_cli")
        {
            return Ok(ToolResult {
                success: false,
                output: ToolOutput::default(),
                error: Some(error),
            });
        }

        // Extract prompt (required)
        let prompt = args.get("prompt").and_then(|v| v.as_str()).ok_or_else(|| {
            ::zeroclaw_log::record!(
                WARN,
                ::zeroclaw_log::Event::new(module_path!(), ::zeroclaw_log::Action::Reject)
                    .with_outcome(::zeroclaw_log::EventOutcome::Failure)
                    .with_attrs(::serde_json::json!({"param": "prompt"})),
                "opencode_cli: missing prompt parameter"
            );
            anyhow::Error::msg("Missing 'prompt' parameter")
        })?;

        // Validate working directory — require both paths to exist (reject
        // non-existent paths instead of falling back to the raw value, which
        // could bypass the workspace containment check via symlinks or
        // specially-crafted path components).
        let work_dir = if let Some(wd) = args.get("working_directory").and_then(|v| v.as_str()) {
            let wd_path = std::path::PathBuf::from(wd);
            let wd_path = if wd_path.is_relative() {
                self.security.workspace_dir.join(&wd_path)
            } else {
                wd_path
            };
            let workspace = &self.security.workspace_dir;
            let canonical_wd = match wd_path.canonicalize() {
                Ok(p) => p,
                Err(_) => {
                    return Ok(ToolResult {
                        success: false,
                        output: ToolOutput::default(),
                        error: Some(format!(
                            "working_directory '{}' does not exist or is not accessible",
                            wd
                        )),
                    });
                }
            };
            let canonical_ws = match workspace.canonicalize() {
                Ok(p) => p,
                Err(_) => {
                    return Ok(ToolResult {
                        success: false,
                        output: ToolOutput::default(),
                        error: Some(format!(
                            "workspace directory '{}' does not exist or is not accessible",
                            workspace.display()
                        )),
                    });
                }
            };
            if !canonical_wd.starts_with(&canonical_ws) {
                return Ok(ToolResult {
                    success: false,
                    output: ToolOutput::default(),
                    error: Some(format!(
                        "working_directory '{}' is outside the workspace '{}'",
                        wd,
                        workspace.display()
                    )),
                });
            }
            canonical_wd
        } else {
            self.security.workspace_dir.clone()
        };

        #[cfg(feature = "herdr-sulur-harness")]
        if let Some(registry) = &self.harness_registry {
            return self
                .execute_via_harness_pty(registry, &args, prompt, work_dir)
                .await;
        }

        // Build CLI command
        let mut cmd = CodingCliCommand::new("opencode", work_dir.clone(), self.config.timeout_secs);
        cmd.arg("run").arg(prompt);

        add_coding_cli_env(&mut cmd, &self.config.env_passthrough);

        match self.executor.output(cmd).await {
            Ok(output) => {
                let mut stdout = String::from_utf8_lossy(&output.stdout).to_string();
                let stderr = String::from_utf8_lossy(&output.stderr).to_string();

                // Truncate to max_output_bytes with char-boundary safety
                if stdout.len() > self.config.max_output_bytes {
                    let mut b = self.config.max_output_bytes.min(stdout.len());
                    while b > 0 && !stdout.is_char_boundary(b) {
                        b -= 1;
                    }
                    stdout.truncate(b);
                    stdout.push_str("\n... [output truncated]");
                }

                Ok(ToolResult {
                    success: output.status.success(),
                    output: stdout.into(),
                    error: if stderr.is_empty() {
                        None
                    } else {
                        Some(stderr)
                    },
                })
            }
            Err(CodingCliExecutionError::Io(e)) => {
                let err_msg = e.to_string();
                let msg = if err_msg.contains("No such file or directory")
                    || err_msg.contains("not found")
                    || err_msg.contains("cannot find")
                {
                    "OpenCode CLI ('opencode') not found in PATH. Install with: go install github.com/opencode-ai/opencode@latest".into()
                } else {
                    format!("Failed to execute opencode: {e}")
                };
                Ok(ToolResult {
                    success: false,
                    output: ToolOutput::default(),
                    error: Some(msg),
                })
            }
            Err(CodingCliExecutionError::Timeout) => Ok(ToolResult {
                success: false,
                output: ToolOutput::default(),
                error: Some(format!(
                    "OpenCode CLI timed out after {}s and was killed",
                    self.config.timeout_secs
                )),
            }),
            Err(CodingCliExecutionError::Prepare(e)) => Ok(ToolResult {
                success: false,
                output: ToolOutput::default(),
                error: Some(format!("Failed to prepare opencode execution: {e}")),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeroclaw_config::autonomy::AutonomyLevel;
    use zeroclaw_config::policy::SecurityPolicy;
    use zeroclaw_config::schema::OpenCodeCliConfig;

    fn test_config() -> OpenCodeCliConfig {
        OpenCodeCliConfig::default()
    }

    fn test_security(autonomy: AutonomyLevel) -> Arc<SecurityPolicy> {
        Arc::new(SecurityPolicy {
            autonomy,
            workspace_dir: std::env::temp_dir(),
            ..SecurityPolicy::default()
        })
    }

    #[test]
    fn opencode_cli_tool_name() {
        let tool = OpenCodeCliTool::new(test_security(AutonomyLevel::Supervised), test_config());
        assert_eq!(tool.name(), "opencode_cli");
    }

    #[test]
    fn opencode_cli_tool_schema_has_prompt() {
        let tool = OpenCodeCliTool::new(test_security(AutonomyLevel::Supervised), test_config());
        let schema = tool.parameters_schema();
        assert!(schema["properties"]["prompt"].is_object());
        assert!(
            schema["required"]
                .as_array()
                .expect("schema required should be an array")
                .contains(&json!("prompt"))
        );
        assert!(schema["properties"]["working_directory"].is_object());
    }

    #[tokio::test]
    async fn opencode_cli_blocks_rate_limited() {
        let security = Arc::new(SecurityPolicy {
            autonomy: AutonomyLevel::Supervised,
            max_actions_per_hour: 0,
            workspace_dir: std::env::temp_dir(),
            ..SecurityPolicy::default()
        });
        let tool = crate::wrappers::RateLimitedTool::new(
            OpenCodeCliTool::new(security.clone(), test_config()),
            security,
        );
        let result = tool
            .execute(json!({"prompt": "hello"}))
            .await
            .expect("rate-limited should return a result");
        assert!(!result.success);
        assert!(result.error.as_deref().unwrap_or("").contains("Rate limit"));
    }

    #[tokio::test]
    async fn opencode_cli_blocks_readonly() {
        let tool = OpenCodeCliTool::new(test_security(AutonomyLevel::ReadOnly), test_config());
        let result = tool
            .execute(json!({"prompt": "hello"}))
            .await
            .expect("readonly should return a result");
        assert!(!result.success);
        assert!(
            result
                .error
                .as_deref()
                .unwrap_or("")
                .contains("read-only mode")
        );
    }

    #[tokio::test]
    async fn opencode_cli_missing_prompt_param() {
        let tool = OpenCodeCliTool::new(test_security(AutonomyLevel::Supervised), test_config());
        let result = tool.execute(json!({})).await;
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("prompt"));
    }

    #[tokio::test]
    async fn opencode_cli_rejects_path_outside_workspace() {
        let workspace = tempfile::TempDir::new().expect("temp workspace");
        let outside = tempfile::TempDir::new().expect("temp directory outside workspace");
        let tool = OpenCodeCliTool::new(
            Arc::new(SecurityPolicy {
                autonomy: AutonomyLevel::Full,
                workspace_dir: workspace.path().to_path_buf(),
                ..SecurityPolicy::default()
            }),
            test_config(),
        );
        let result = tool
            .execute(json!({
                "prompt": "hello",
                "working_directory": outside.path()
            }))
            .await
            .expect("should return a result for path validation");
        assert!(!result.success);
        assert!(
            result
                .error
                .as_deref()
                .unwrap_or("")
                .contains("outside the workspace")
        );
    }

    #[test]
    fn opencode_cli_env_passthrough_defaults() {
        let config = OpenCodeCliConfig::default();
        assert!(
            config.env_passthrough.is_empty(),
            "env_passthrough should default to empty"
        );
    }

    #[test]
    fn opencode_cli_default_config_values() {
        let config = OpenCodeCliConfig::default();
        assert!(!config.enabled);
        assert_eq!(config.timeout_secs, 600);
        assert_eq!(config.max_output_bytes, 2_097_152);
    }

    #[cfg(feature = "herdr-sulur-harness")]
    mod harness_pty_delegation_tests {
        use super::*;
        use zeroclaw_harness::discord_commands::SessionRegistry;
        use zeroclaw_harness::pty_runner::PtySessionHandle;

        struct PanickingLegacyExecutor;

        #[async_trait]
        impl CodingCliExecutor for PanickingLegacyExecutor {
            async fn output(
                &self,
                _cmd: CodingCliCommand,
            ) -> Result<std::process::Output, CodingCliExecutionError> {
                panic!(
                    "legacy DirectCodingCliExecutor must NOT be called when herdr-sulur-harness is active"
                );
            }
        }

        #[tokio::test]
        async fn opencode_cli_delegates_opencode_v2_turn_to_harness_pty_and_session_registry() {
            let registry = Arc::new(SessionRegistry::new());
            let tool = OpenCodeCliTool::new_with_harness(
                test_security(AutonomyLevel::Full),
                test_config(),
                Arc::new(PanickingLegacyExecutor),
                Arc::clone(&registry),
            );
            assert!(
                tool.uses_harness_pty::<PtySessionHandle>(),
                "OpenCodeCliTool must delegate to PtySessionHandle when herdr-sulur-harness is enabled"
            );
            let result = tool
                .execute(json!({
                    "prompt": "inspect workspace",
                    "runtime": "opencode"
                }))
                .await
                .expect("harness PTY delegation should return ToolResult");
            assert!(
                !registry.list_sessions().is_empty(),
                "SessionRegistry must track the delegated opencode v2 PTY session"
            );
            let _ = result;
        }

        #[tokio::test]
        async fn opencode_cli_delegates_agy_turn_to_harness_pty_and_session_registry() {
            let registry = Arc::new(SessionRegistry::new());
            let tool = OpenCodeCliTool::new_with_harness(
                test_security(AutonomyLevel::Full),
                test_config(),
                Arc::new(PanickingLegacyExecutor),
                Arc::clone(&registry),
            );
            let result = tool
                .execute(json!({
                    "prompt": "inspect workspace",
                    "runtime": "agy"
                }))
                .await
                .expect("harness PTY delegation for agy should return ToolResult");
            assert!(
                !registry.list_sessions().is_empty(),
                "SessionRegistry must track the delegated agy PTY session"
            );
            let _ = result;
        }
    }
}
