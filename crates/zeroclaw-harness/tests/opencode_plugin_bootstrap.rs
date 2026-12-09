//! Contract tests for OpenCode v1/v2 plugin auto-bootstrap & Tier-2 regex fallback (`T021`).

use std::fs;
use tempfile::TempDir;
use zeroclaw_config::harness::HerdrHarnessConfig;
use zeroclaw_harness::detector::{AgentDetectionConfig, CompiledAgentProfile};
use zeroclaw_harness::opencode_plugin::{
    BootstrapOutcome, PluginBootstrapTarget, SessionResumePlan, bootstrap_opencode_plugins,
    dispatch_herdr_shim_args, ensure_agy_herdr_shim,
};
use zeroclaw_harness::pty_runner::{HarnessSessionPhase, HarnessStateMachine};

fn herdr_cfg(auto_install: bool, target: &PluginBootstrapTarget) -> HerdrHarnessConfig {
    HerdrHarnessConfig {
        auto_install_opencode_plugin: auto_install,
        stream_debounce_ms: 1_200,
        stream_tail_chars: 1_800,
        opencode_config_dir: Some(target.config_dir.clone()),
        opencode_state_dir: Some(target.state_dir.clone()),
    }
}

#[test]
fn jsonc_comment_preserving_registration_installs_v1_and_v2_plugins() {
    let tmp = TempDir::new().expect("tempdir");
    let config_dir = tmp.path().join("opencode-config");
    let state_dir = tmp.path().join("opencode-state");
    fs::create_dir_all(&config_dir).expect("create config_dir");
    fs::create_dir_all(&state_dir).expect("create state_dir");

    let tui_jsonc = config_dir.join("tui.jsonc");
    fs::write(
        &tui_jsonc,
        r#"{
  // User comment that must be preserved
  "theme": "tokyonight",
  "plugin": [
    "./existing-plugin.js", // trailing comment
  ],
}
"#,
    )
    .expect("write tui.jsonc");

    let cli_json = config_dir.join("cli.json");
    fs::write(
        &cli_json,
        r#"{
  /* block comment preserved */
  "plugins": [
    "./other-cli-plugin",
  ]
}
"#,
    )
    .expect("write cli.json");

    let target = PluginBootstrapTarget {
        config_dir: config_dir.clone(),
        state_dir,
    };
    let cfg = herdr_cfg(true, &target);

    let outcome = bootstrap_opencode_plugins(&target, &cfg);
    assert!(
        matches!(outcome, BootstrapOutcome::Installed { .. }),
        "expected Installed, got {outcome:?}"
    );

    let tui_after = fs::read_to_string(&tui_jsonc).expect("read tui.jsonc");
    assert!(tui_after.contains("// User comment that must be preserved"));
    assert!(tui_after.contains("./existing-plugin.js"));
    assert!(tui_after.contains("./herdr-tui-session.js"));

    let cli_after = fs::read_to_string(&cli_json).expect("read cli.json");
    assert!(cli_after.contains("/* block comment preserved */"));
    assert!(cli_after.contains("./other-cli-plugin"));
    assert!(cli_after.contains("./herdr-opencode"));

    assert!(config_dir.join("herdr-tui-session.js").exists());
    assert!(config_dir.join("herdr-agent-state.js").exists());
    assert!(config_dir.join("herdr-opencode").join("tui.js").exists());
}

#[test]
fn v1_migration_pending_defers_creating_cli_json_when_tui_json_or_kv_json_exists() {
    let tmp = TempDir::new().expect("tempdir");
    let config_dir = tmp.path().join("opencode-config");
    let state_dir = tmp.path().join("opencode-state");
    fs::create_dir_all(&config_dir).expect("create config_dir");
    fs::create_dir_all(&state_dir).expect("create state_dir");

    let legacy_tui = config_dir.join("tui.json");
    let kv_json = state_dir.join("kv.json");
    fs::write(&legacy_tui, r#"{"theme": "dark"}"#).expect("write tui.json");
    fs::write(&kv_json, r#"{"migrated": false}"#).expect("write kv.json");

    let target = PluginBootstrapTarget {
        config_dir: config_dir.clone(),
        state_dir,
    };
    let cfg = herdr_cfg(true, &target);

    let outcome = bootstrap_opencode_plugins(&target, &cfg);
    match outcome {
        BootstrapOutcome::DeferredV1Migration { pending_sources } => {
            assert!(
                !pending_sources.is_empty(),
                "pending_sources must list tui.json/kv.json"
            );
        }
        other => panic!("expected DeferredV1Migration, got {other:?}"),
    }
    assert!(
        !config_dir.join("cli.json").exists(),
        "cli.json must NOT be created while V1 migration is pending"
    );
}

#[test]
fn idempotent_duplicate_matching_handles_string_object_and_tuple_entries() {
    let cases = [
        r#"{"plugins": ["./herdr-opencode"]}"#,
        r#"{"plugins": [{"package": "./herdr-opencode"}]}"#,
        r#"{"plugins": [["./herdr-opencode", {"enabled": true}]]}"#,
    ];

    for (idx, cli_body) in cases.iter().enumerate() {
        let tmp = TempDir::new().expect("tempdir");
        let config_dir = tmp.path().join("opencode-config");
        let state_dir = tmp.path().join("opencode-state");
        fs::create_dir_all(&config_dir).expect("create config_dir");
        fs::create_dir_all(&state_dir).expect("create state_dir");

        fs::write(
            config_dir.join("tui.jsonc"),
            r#"{"plugin": ["./herdr-tui-session.js"]}"#,
        )
        .expect("write tui.jsonc");
        fs::write(config_dir.join("cli.json"), cli_body).expect("write cli.json");

        let target = PluginBootstrapTarget {
            config_dir: config_dir.clone(),
            state_dir,
        };
        let cfg = herdr_cfg(true, &target);

        let outcome = bootstrap_opencode_plugins(&target, &cfg);
        assert_eq!(
            outcome,
            BootstrapOutcome::AlreadyConfigured,
            "case {idx} must be idempotent AlreadyConfigured"
        );
        let cli_after = fs::read_to_string(config_dir.join("cli.json")).expect("read cli.json");
        assert_eq!(
            cli_after.matches("./herdr-opencode").count(),
            1,
            "case {idx} must not duplicate ./herdr-opencode"
        );
    }
}

#[test]
fn hard_link_guard_rejects_multi_linked_target_and_leaves_no_temp_files() {
    let tmp = TempDir::new().expect("tempdir");
    let config_dir = tmp.path().join("opencode-config");
    let state_dir = tmp.path().join("opencode-state");
    fs::create_dir_all(&config_dir).expect("create config_dir");
    fs::create_dir_all(&state_dir).expect("create state_dir");

    let cli_json = config_dir.join("cli.json");
    let original = r#"{"plugins": []}"#;
    fs::write(&cli_json, original).expect("write cli.json");
    let hard_link = tmp.path().join("cli-hardlink.json");

    let target = PluginBootstrapTarget {
        config_dir: config_dir.clone(),
        state_dir,
    };
    let cfg = herdr_cfg(true, &target);

    match fs::hard_link(&cli_json, &hard_link) {
        Ok(()) => {
            let outcome = bootstrap_opencode_plugins(&target, &cfg);
            assert!(
                matches!(outcome, BootstrapOutcome::FallbackRegex { .. }),
                "multi-hard-link target must safely reject into FallbackRegex, got {outcome:?}"
            );
            assert_eq!(
                fs::read_to_string(&cli_json).expect("read cli.json"),
                original,
                "original cli.json must remain unmodified on safety rejection"
            );
        }
        Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
            // Sandbox denies fs::hard_link; verify non-regular-file safety guard & temp cleanup.
            fs::remove_file(&cli_json).expect("remove cli.json");
            fs::create_dir_all(&cli_json).expect("create dir at cli.json");
            let outcome = bootstrap_opencode_plugins(&target, &cfg);
            assert!(
                matches!(outcome, BootstrapOutcome::FallbackRegex { .. }),
                "non-regular-file target must safely reject into FallbackRegex, got {outcome:?}"
            );
        }
        Err(err) => panic!("unexpected hard_link error: {err}"),
    }

    let leftover_tmp = fs::read_dir(&config_dir)
        .expect("read config_dir")
        .filter_map(Result::ok)
        .any(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .contains(".tmp")
        });
    assert!(!leftover_tmp, "no .tmp files may remain after write/guard failure");
}

#[test]
fn tier2_regex_fallback_activates_when_auto_install_disabled() {
    let tmp = TempDir::new().expect("tempdir");
    let target = PluginBootstrapTarget {
        config_dir: tmp.path().join("opencode-config"),
        state_dir: tmp.path().join("opencode-state"),
    };
    let cfg = herdr_cfg(false, &target);

    let outcome = bootstrap_opencode_plugins(&target, &cfg);
    assert!(
        matches!(outcome, BootstrapOutcome::FallbackRegex { .. }),
        "auto_install_opencode_plugin = false must return FallbackRegex, got {outcome:?}"
    );
    assert!(
        !target.config_dir.exists(),
        "disabled auto-install must not create config_dir or plugin files"
    );

    let profile_toml = r#"
id = "opencode"
version = "2026.06.10.1"

[[rules]]
id = "approval_prompt"
priority = 10
state = "blocked"
region = "bottom_non_empty_lines(10)"
line_regex = ["Allow .*\\? \\(y/n\\)"]
"#;
    let parsed = AgentDetectionConfig::from_toml_str(profile_toml).expect("parse opencode profile");
    let compiled = CompiledAgentProfile::compile(
        parsed
            .profiles
            .into_iter()
            .next()
            .expect("opencode profile"),
    )
    .expect("compile profile");
    let mut sm = HarnessStateMachine::new("sess-fallback-1".to_string(), compiled, 1_000, 900);

    let events = sm.on_pty_bytes(b"Allow bash command? (y/n)\n", 1_500);
    assert_eq!(sm.phase(), HarnessSessionPhase::AwaitingApproval);
    assert!(!events.is_empty());
}

#[test]
fn session_resume_plan_builds_opencode_and_agy_argv_and_rejects_invalid_ids() {
    let worktree = std::path::PathBuf::from("/tmp/ws-worktree");

    let oc = SessionResumePlan::build("opencode", Some("ses_123"), &worktree)
        .expect("valid opencode session resume plan");
    assert_eq!(oc.agent, "opencode");
    assert_eq!(oc.session_id, "ses_123");
    assert_eq!(oc.worktree_path, worktree);
    assert_eq!(oc.argv, vec!["opencode", "--session", "ses_123"]);

    let agy = SessionResumePlan::build("agy", Some("conv-456"), &worktree)
        .expect("valid agy session resume plan");
    assert_eq!(agy.agent, "agy");
    assert_eq!(agy.session_id, "conv-456");
    assert_eq!(agy.worktree_path, worktree);
    assert_eq!(agy.argv, vec!["agy", "--conversation", "conv-456"]);

    assert!(SessionResumePlan::build("opencode", None, &worktree).is_none());
    assert!(SessionResumePlan::build("opencode", Some(""), &worktree).is_none());
    let too_long = "a".repeat(257);
    assert!(SessionResumePlan::build("opencode", Some(&too_long), &worktree).is_none());
    assert!(SessionResumePlan::build("agy", Some("conv\n123"), &worktree).is_none());
    assert!(SessionResumePlan::build("agy", Some("conv\x00123"), &worktree).is_none());
    assert!(SessionResumePlan::build("unknown-agent", Some("ses_123"), &worktree).is_none());
}

#[tokio::test]
async fn agy_herdr_bin_shim_dispatches_pane_report_agent_session_over_ipc_socket() {
    use tokio_util::sync::CancellationToken;
    use zeroclaw_harness::detector::HerdrIpcListener;

    let tmp = TempDir::new().expect("tempdir");
    let shim_path = ensure_agy_herdr_shim(tmp.path()).expect("generate HERDR_BIN_PATH shim");
    assert!(shim_path.exists());

    let cancel = CancellationToken::new();
    let mut listener = HerdrIpcListener::bind("pane-agy-42", cancel.child_token())
        .expect("bind HerdrIpcListener");
    let endpoint = listener.endpoint_path().to_string();

    dispatch_herdr_shim_args(
        &[
            "pane",
            "report-agent-session",
            "pane-agy-42",
            "--agent",
            "agy",
            "--agent-session-id",
            "conv-789",
        ],
        &endpoint,
    )
    .await
    .expect("dispatch pane report-agent-session over socket");

    let msg = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        listener.receiver_mut().recv(),
    )
    .await
    .expect("ipc recv timeout")
    .expect("ipc message received");

    assert_eq!(msg.pane_id, "pane-agy-42");
    assert_eq!(msg.event, "pane.report_agent_session");
    assert_eq!(msg.agent_session_id.as_deref(), Some("conv-789"));

    cancel.cancel();
}
