//! Exercise the real UI callbacks against the shared update worker.
#![cfg(all(feature = "ui-introspection", not(target_arch = "wasm32")))]

mod support;

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use cm_core::UpdateChannel;
use cm_update::{
    Architecture, AssetKind, BackendCapabilities, BackendCommand, BackendEvent, CompletionAction,
    CurrentBuild, InstallContext, ManifestAsset, Platform, StagedUpdate, UpdateBackend,
    UpdateCandidate, UpdateCommand, UpdateController, UpdateError, UpdatePreferences, UpdateWorker,
};
use support::{harness, harness_with_update, harness_with_update_on_home, pump_ticks};

struct RecordingBackend {
    completion: CompletionAction,
    commands: Arc<Mutex<Vec<BackendCommand>>>,
    events: Arc<Mutex<Vec<BackendEvent>>>,
}

impl UpdateBackend for RecordingBackend {
    fn capabilities(&self) -> BackendCapabilities {
        BackendCapabilities {
            can_download: true,
            can_install: true,
            completion: self.completion,
        }
    }

    fn submit(&mut self, command: BackendCommand) -> Result<(), UpdateError> {
        self.commands.lock().unwrap().push(command);
        Ok(())
    }

    fn drain_events(&mut self) -> Vec<BackendEvent> {
        std::mem::take(&mut *self.events.lock().unwrap())
    }

    fn shutdown(&mut self, _deadline: Instant) {}
}

fn wait_for(mut predicate: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        pump_ticks(1);
        if predicate() {
            return;
        }
        assert!(Instant::now() < deadline, "update worker timed out");
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn updates_suite() {
    i_slint_backend_testing::init_integration_test_with_mock_time();

    update_actions_use_the_platform_handoff_without_closing_sessions();
    quiet_auto_update_and_preferences_hibernate_redraw_scheduler();
    restart_to_apply_keeps_redraw_awake_across_begin_completion_handoff();
}

fn build_ready_controller(
    completion: CompletionAction,
    commands: Arc<Mutex<Vec<BackendCommand>>>,
    events: Arc<Mutex<Vec<BackendEvent>>>,
) -> UpdateController<RecordingBackend> {
    let backend = RecordingBackend {
        completion,
        commands: commands.clone(),
        events: events.clone(),
    };
    let candidate = UpdateCandidate {
        version: "0.2.0".parse().unwrap(),
        revision: 2,
        commit: [1; 20],
        channel: UpdateChannel::Stable,
        release_tag: "v0.2.0".into(),
        minimum_updater_version: "0.1.0".parse().unwrap(),
        asset: ManifestAsset {
            platform: Platform::Linux,
            architecture: Architecture::X86_64,
            kind: AssetKind::LinuxDeb,
            asset_name: "conman.deb".into(),
            byte_length: 1,
            sha256: cm_update::sha256_hex(&[0]),
        },
        release_url: "https://github.com/MarcoS0ft/ConMan/releases/tag/v0.2.0".into(),
    };
    let mut controller = UpdateController::new(
        backend,
        CurrentBuild {
            version: "0.1.0".parse().unwrap(),
            commit: Some([1; 20]),
            revision: Some(1),
            dirty: false,
            platform: Platform::Linux,
            architecture: Architecture::X86_64,
            install: InstallContext::Package,
        },
        "0.1.0".parse().unwrap(),
        UpdatePreferences {
            auto_check: false,
            auto_download: false,
            channel: Some(UpdateChannel::Stable),
        },
    );
    controller.dispatch(UpdateCommand::CheckNow).unwrap();
    events.lock().unwrap().push(BackendEvent::Candidate {
        generation: controller.generation(),
        candidate: candidate.clone(),
    });
    controller.poll_backend();
    controller
        .dispatch(UpdateCommand::DownloadAvailable)
        .unwrap();
    events.lock().unwrap().push(BackendEvent::Ready {
        generation: controller.generation(),
        staged: StagedUpdate {
            byte_length: candidate.asset.byte_length,
            sha256: candidate.asset.sha256.clone(),
            candidate,
            platform_token: "test-staging".into(),
        },
    });
    controller.poll_backend();
    commands.lock().unwrap().clear();
    controller
}

fn update_actions_use_the_platform_handoff_without_closing_sessions() {
    let (h, _, _) = harness();
    assert!(!h.ui.get_update_enabled());
    assert!(h.ui.get_update_status().contains("unavailable"));
    drop(h);

    for completion in [
        CompletionAction::RestartToApply,
        CompletionAction::FinishInSystemInstaller,
        CompletionAction::OpenDownloadedArtifact,
        CompletionAction::OpenReleasePage,
        CompletionAction::ManagedExternally,
    ] {
        let commands = Arc::new(Mutex::new(Vec::new()));
        let events = Arc::new(Mutex::new(Vec::new()));
        let controller = build_ready_controller(completion, commands.clone(), events.clone());
        let (handle, worker) = UpdateWorker::spawn(controller);
        let (h, _, _) = harness_with_update(handle);
        wait_for(|| h.ui.get_update_ready());
        assert!(h.ui.get_update_enabled());
        h.ui.invoke_update_primary();
        if completion == CompletionAction::RestartToApply {
            assert!(h.ui.get_close_confirm_open());
            assert_eq!(
                h.ui.get_close_confirm_title().as_str(),
                "Restart to complete update?"
            );
            assert_eq!(
                h.ui.get_close_confirm_message().as_str(),
                "Connection Manager has 1 active connection. Restarting will disconnect it before applying the update."
            );
            h.ui.invoke_close_confirm_cancel();
            assert!(commands.lock().unwrap().is_empty());
        } else if completion == CompletionAction::ManagedExternally {
            assert!(commands.lock().unwrap().is_empty());
            assert!(!h.ui.get_close_confirm_open());
        } else {
            wait_for(|| !commands.lock().unwrap().is_empty());
            assert!(matches!(
                commands.lock().unwrap().as_slice(),
                [BackendCommand::BeginCompletion { .. }]
            ));
            assert!(!h.ui.get_close_confirm_open());
        }
        drop(h);
        drop(worker);
    }
}

/// P14.15b Finding #1 regression: with a real `UpdateHandle` where `auto_check`
/// is `false` (so `StartAutomatic` and quiet `PreferencesChanged` emit 0
/// events), `RedrawScheduler` must transition cleanly to `Hibernated` (0 Hz)
/// once the 1s startup delay + 500ms bounded poll window elapse.
fn quiet_auto_update_and_preferences_hibernate_redraw_scheduler() {
    let commands = Arc::new(Mutex::new(Vec::new()));
    let events = Arc::new(Mutex::new(Vec::new()));
    let backend = RecordingBackend {
        completion: CompletionAction::RestartToApply,
        commands: commands.clone(),
        events,
    };
    let controller = UpdateController::new(
        backend,
        CurrentBuild {
            version: "0.1.0".parse().unwrap(),
            commit: Some([1; 20]),
            revision: Some(1),
            dirty: false,
            platform: Platform::Linux,
            architecture: Architecture::X86_64,
            install: InstallContext::Package,
        },
        "0.1.0".parse().unwrap(),
        UpdatePreferences {
            auto_check: false,
            auto_download: false,
            channel: Some(UpdateChannel::Stable),
        },
    );
    let (handle, worker) = UpdateWorker::spawn(controller);
    let (h, _, _) = harness_with_update_on_home(handle);

    // Initially awake while awaiting the initial snapshot and 1s auto-check window.
    assert!(h.redraw_running());
    wait_for(|| h.ui.get_update_enabled());

    // After the 1s startup window + quiet StartAutomatic + 500ms bounded poll
    // window elapse, RedrawScheduler must hibernate to 0 Hz.
    wait_for(|| !h.redraw_running());
    assert_eq!(
        h.redraw_interval_ms(),
        None,
        "quiet StartAutomatic must not latch update poll forever"
    );
    assert!(
        commands.lock().unwrap().is_empty(),
        "auto_check: false must emit zero backend check commands"
    );

    // A quiet PreferencesChanged (toggling auto_download while auto_check is
    // false emits 0 events) wakes briefly for the bounded poll window, then
    // hibernates again cleanly.
    h.ui.invoke_settings_auto_download_updates_changed(true);
    assert!(
        h.redraw_running(),
        "PreferencesChanged must wake RedrawScheduler for its bounded poll window"
    );
    assert_eq!(h.redraw_interval_ms(), Some(16));
    wait_for(|| !h.redraw_running());
    assert_eq!(
        h.redraw_interval_ms(),
        None,
        "quiet PreferencesChanged must return RedrawScheduler to Hibernated"
    );

    drop(h);
    drop(worker);
}

/// P14.15b Finding #2 regression: triggering `RestartToApply` with zero active
/// sessions submits `BeginCompletion` via `close::tick_update_completion` and
/// keeps `RedrawScheduler` awake across the worker round-trip so the handoff
/// status event is drained promptly.
fn restart_to_apply_keeps_redraw_awake_across_begin_completion_handoff() {
    let commands = Arc::new(Mutex::new(Vec::new()));
    let events = Arc::new(Mutex::new(Vec::new()));
    let controller = build_ready_controller(
        CompletionAction::RestartToApply,
        commands.clone(),
        events.clone(),
    );
    let (handle, worker) = UpdateWorker::spawn(controller);
    let (h, _, _) = harness_with_update_on_home(handle);

    wait_for(|| h.ui.get_update_ready());
    // Let the initial startup + quiet StartAutomatic window hibernate first so
    // we prove RestartToApply wakes and stays awake through BeginCompletion.
    wait_for(|| !h.redraw_running());

    h.ui.invoke_update_primary();
    assert!(!h.ui.get_close_confirm_open());
    assert!(h.redraw_running());

    // First tick drains 0 active sessions and submits `BeginCompletion`:
    // RedrawScheduler must stay awake while awaiting the worker reply.
    pump_ticks(1);
    assert!(
        h.redraw_running(),
        "RedrawScheduler must stay armed after tick_update_completion submits BeginCompletion"
    );

    wait_for(|| !commands.lock().unwrap().is_empty());
    let generation = match commands.lock().unwrap().as_slice() {
        [BackendCommand::BeginCompletion { generation, .. }] => *generation,
        other => panic!("expected BeginCompletion command, got {other:?}"),
    };
    events
        .lock()
        .unwrap()
        .push(BackendEvent::CompletionHandoffStarted { generation });
    wait_for(|| {
        h.ui.get_update_status()
            .contains("Handing update to the platform installer")
    });

    drop(h);
    drop(worker);
}
