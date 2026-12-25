//! Editable application preferences and their live UI/runtime projection.

#[cfg(feature = "agent-mode")]
use cm_core::ScopeSet;
use cm_core::{
    AccentColor, AppConfigStore, AppSettings, AppState, Density, LocalSettings, RendererBackend,
    SettingKey, SettingsService, ShortcutId, ShortcutValidationError, StartupBehavior,
    TerminalTheme, ThemeMode, UNBOUND_VALUE,
};
use slint::{ComponentHandle, ModelRc, SharedString, VecModel};

use crate::AppWindow;
use crate::input;

use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ShortcutRecorderTarget {
    Settings(ShortcutId),
    Palette(ShortcutId),
}

impl ShortcutRecorderTarget {
    const fn id(self) -> ShortcutId {
        match self {
            Self::Settings(id) | Self::Palette(id) => id,
        }
    }
}

#[derive(Debug, Default, Clone)]
pub(super) struct ShortcutRecorderState {
    pub(super) target: Option<ShortcutRecorderTarget>,
    pub(super) error: Option<(ShortcutId, String)>,
}

pub(super) fn wire_settings_ctl(ctx: &Ctx) {
    ctx.ui.set_native_settings_available(true);
    ctx.ui.set_shortcuts_editable(true);
    wire_settings_search_edited(ctx);
    wire_settings_page_closed(ctx);
    wire_shortcut_recorder(ctx);
    wire_theme_changed(ctx);
    wire_density_changed(ctx);
    wire_accent_changed(ctx);
    wire_terminal_theme_changed(ctx);
    wire_settings_font_family_changed(ctx);
    wire_settings_font_size_changed(ctx);
    wire_scrollback_limit_changed(ctx);
    wire_always_show_scrollbar_changed(ctx);
    wire_settings_shell_path_changed(ctx);
    wire_settings_shell_args_changed(ctx);
    wire_settings_shell_cwd_changed(ctx);
    wire_plain_copy_paste_changed(ctx);
    wire_copy_on_select_changed(ctx);
    wire_confirm_close_active_tab_changed(ctx);
    wire_confirm_quit_active_connections_changed(ctx);
    wire_auto_accept_ssh_host_keys_changed(ctx);
    wire_auto_accept_rdp_certificates_changed(ctx);
    wire_startup_behavior_changed(ctx);
    wire_render_backend_changed(ctx);
    wire_open_config(ctx);
    wire_reload_config(ctx);
    wire_copy_build_info(ctx);
    #[cfg(feature = "agent-mode")]
    wire_agent_mode_ctl(ctx);
    apply_keymap_to_ui(&ctx.state, &ctx.ui);
}

fn persist(store: &dyn AppConfigStore, key: SettingKey, value: &str) {
    if let Err(error) = SettingsService::new(store).set(key, value) {
        tracing::warn!(key = key.as_str(), %error, "failed to save setting");
    }
}

fn theme_from_index(index: i32) -> ThemeMode {
    match index {
        0 => ThemeMode::Dark,
        1 => ThemeMode::Light,
        _ => ThemeMode::System,
    }
}

fn theme_index(theme: ThemeMode) -> i32 {
    match theme {
        ThemeMode::Dark => 0,
        ThemeMode::Light => 1,
        ThemeMode::System => 2,
    }
}

fn accent_from_index(index: i32) -> AccentColor {
    match index {
        1 => AccentColor::Teal,
        2 => AccentColor::Green,
        3 => AccentColor::Purple,
        4 => AccentColor::System,
        _ => AccentColor::Blue,
    }
}

fn accent_index(accent: AccentColor) -> i32 {
    match accent {
        AccentColor::Blue => 0,
        AccentColor::Teal => 1,
        AccentColor::Green => 2,
        AccentColor::Purple => 3,
        AccentColor::System => 4,
    }
}

fn density_from_index(index: i32) -> Density {
    if index == 1 {
        Density::Cosy
    } else {
        Density::Compact
    }
}

fn density_index(density: Density) -> i32 {
    i32::from(density == Density::Cosy)
}

fn terminal_theme_from_index(index: i32) -> TerminalTheme {
    if index == 1 {
        TerminalTheme::Light
    } else {
        TerminalTheme::Dark
    }
}

fn terminal_theme_index(theme: TerminalTheme) -> i32 {
    i32::from(theme == TerminalTheme::Light)
}

fn startup_from_index(index: i32) -> StartupBehavior {
    if index == 1 {
        StartupBehavior::Restore
    } else {
        StartupBehavior::Clean
    }
}

fn startup_index(startup: StartupBehavior) -> i32 {
    i32::from(startup == StartupBehavior::Restore)
}

fn render_backend_from_index(index: i32) -> RendererBackend {
    match index {
        1 => RendererBackend::Software,
        2 => RendererBackend::Accelerated,
        _ => RendererBackend::Auto,
    }
}

fn render_backend_index(backend: RendererBackend) -> i32 {
    match backend {
        RendererBackend::Auto => 0,
        RendererBackend::Software => 1,
        RendererBackend::Accelerated => 2,
    }
}

fn wire_render_backend_changed(ctx: &Ctx) {
    ctx.ui.on_render_backend_changed({
        let store = ctx.config_store.clone();
        move |index| {
            persist(
                store.as_ref(),
                SettingKey::RendererBackend,
                render_backend_from_index(index).as_str(),
            );
        }
    });
}

#[cfg(feature = "agent-mode")]
fn agent_mode_scopes_from_ui(ui: &AppWindow) -> ScopeSet {
    ScopeSet {
        read: ui.get_agent_mode_scope_read(),
        write: ui.get_agent_mode_scope_write(),
        execute: ui.get_agent_mode_scope_execute(),
    }
}

#[cfg(feature = "agent-mode")]
fn persist_and_reload_agent_mode_scopes(
    store: &dyn AppConfigStore,
    agent_mode: &Option<crate::AgentModeConfig>,
    scopes: ScopeSet,
) {
    persist(store, SettingKey::AutomationScopes, &scopes.format());
    if let Some(config) = agent_mode
        && let Ok(mut guard) = config.scopes.write()
    {
        *guard = scopes;
    }
}

#[cfg(feature = "agent-mode")]
fn wire_agent_mode_ctl(ctx: &Ctx) {
    ctx.ui.on_agent_mode_enabled_changed({
        let store = ctx.config_store.clone();
        move |enabled| {
            persist(
                store.as_ref(),
                SettingKey::AutomationEnabled,
                if enabled { "true" } else { "false" },
            );
        }
    });

    macro_rules! wire_scope {
        ($callback:ident) => {
            ctx.ui.$callback({
                let store = ctx.config_store.clone();
                let agent_mode = ctx.state.borrow().agent_mode.clone();
                let weak = ctx.ui.as_weak();
                move |_| {
                    let Some(ui) = weak.upgrade() else { return };
                    persist_and_reload_agent_mode_scopes(
                        store.as_ref(),
                        &agent_mode,
                        agent_mode_scopes_from_ui(&ui),
                    );
                }
            });
        };
    }
    wire_scope!(on_agent_mode_scope_read_changed);
    wire_scope!(on_agent_mode_scope_write_changed);
    wire_scope!(on_agent_mode_scope_execute_changed);
}

#[cfg(feature = "agent-mode")]
pub(super) fn apply_agent_mode_to_ui(
    store: &dyn AppConfigStore,
    agent_mode: Option<&crate::AgentModeConfig>,
    ui: &AppWindow,
) {
    ui.set_agent_mode_available(true);
    match SettingsService::new(store).load_automation() {
        Ok(automation) => {
            ui.set_agent_mode_enabled(automation.enabled);
            ui.set_agent_mode_scope_read(automation.scopes.read);
            ui.set_agent_mode_scope_write(automation.scopes.write);
            ui.set_agent_mode_scope_execute(automation.scopes.execute);
        }
        Err(error) => tracing::warn!(%error, "failed to load automation settings"),
    }
    ui.set_agent_mode_connection_details(
        agent_mode
            .map(|config| format!("127.0.0.1:{}", config.external_port))
            .unwrap_or_default()
            .into(),
    );
}

fn wire_settings_search_edited(ctx: &Ctx) {
    ctx.ui.on_settings_search_edited({
        let state = ctx.state.clone();
        let weak = ctx.ui.as_weak();
        move |query| {
            let Some(ui) = weak.upgrade() else { return };
            let detach = ui.get_pane_detach_available();
            let broadcast = ui.get_pane_broadcast_available();
            let (mask, items, cancel_rec) = {
                let st = state.borrow();
                let mask = crate::settings_search::compute_settings_filter_with_keymap(
                    query.as_str(),
                    ui.get_native_settings_available(),
                    ui.get_agent_mode_available(),
                    detach,
                    broadcast,
                    &st.keymap,
                );
                let cancel_rec = match st.shortcut_recorder.target {
                    Some(ShortcutRecorderTarget::Settings(id)) => {
                        !crate::settings_search::shortcut_row_matches_query(
                            id,
                            &st.keymap,
                            query.as_str(),
                            detach,
                            broadcast,
                        )
                    }
                    _ => false,
                };
                let error_for = st
                    .shortcut_recorder
                    .error
                    .as_ref()
                    .map(|(id, msg)| (*id, msg.as_str()));
                let items = crate::shortcuts::settings_shortcut_items(
                    &st.keymap,
                    query.as_str(),
                    detach,
                    broadcast,
                    error_for,
                );
                (mask, items, cancel_rec)
            };
            if cancel_rec {
                cancel_recording_inner(&state, &ui, false);
            }
            ui.set_settings_filter(mask);
            ui.set_shortcut_items(ModelRc::from(Rc::new(VecModel::from(items))));
        }
    });
}

fn refresh_settings_shortcut_model(state: &Rc<RefCell<State>>, ui: &AppWindow) {
    let query = ui.get_settings_search_query();
    let detach = ui.get_pane_detach_available();
    let broadcast = ui.get_pane_broadcast_available();
    let (items, any_modified, mask) = {
        let st = state.borrow();
        let error_for = st
            .shortcut_recorder
            .error
            .as_ref()
            .map(|(id, msg)| (*id, msg.as_str()));
        let items = crate::shortcuts::settings_shortcut_items(
            &st.keymap,
            query.as_str(),
            detach,
            broadcast,
            error_for,
        );
        let mask = crate::settings_search::compute_settings_filter_with_keymap(
            query.as_str(),
            ui.get_native_settings_available(),
            ui.get_agent_mode_available(),
            detach,
            broadcast,
            &st.keymap,
        );
        (items, st.keymap.any_modified(), mask)
    };
    ui.set_shortcut_items(ModelRc::from(Rc::new(VecModel::from(items))));
    ui.set_any_shortcut_modified(any_modified);
    ui.set_settings_filter(mask);
}

/// Project `state.keymap` live across all UI surfaces: Home
/// (`launchpad-shortcuts`), Settings rows & search mask, `SessionActionsMenu`,
/// hover tooltips (via `shortcut-items`), and an open `Ctrl+K` palette.
pub(super) fn apply_keymap_to_ui(state: &Rc<RefCell<State>>, ui: &AppWindow) {
    let detach = ui.get_pane_detach_available();
    let broadcast = ui.get_pane_broadcast_available();
    let home_items = {
        let st = state.borrow();
        crate::shortcuts::home_shortcut_items_for_keymap(&st.keymap, detach, broadcast)
    };
    ui.set_launchpad_shortcuts(ModelRc::from(Rc::new(VecModel::from(home_items))));
    refresh_settings_shortcut_model(state, ui);
    crate::overlay_search::refresh_session_actions(ui);
    palette::refresh_open_normal_palette_from_state(state, ui);
}

fn cancel_recording_inner(state: &Rc<RefCell<State>>, ui: &AppWindow, restore_palette_focus: bool) {
    let was_palette = {
        let mut st = state.borrow_mut();
        let was_palette = matches!(
            st.shortcut_recorder.target,
            Some(ShortcutRecorderTarget::Palette(_))
        );
        st.shortcut_recorder.target = None;
        st.shortcut_recorder.error = None;
        st.global_shortcut_latch.clear();
        was_palette
    };
    ui.set_recording_shortcut_id(-1);
    ui.set_palette_recording_shortcut_id(-1);
    ui.set_shortcut_recording_preview(SharedString::default());
    if was_palette {
        ui.set_palette_hint(SharedString::default());
        if restore_palette_focus && ui.get_palette_open() {
            ui.set_palette_focus_input_revision(
                ui.get_palette_focus_input_revision().wrapping_add(1),
            );
        }
    }
    refresh_settings_shortcut_model(state, ui);
}

fn set_recording_error(
    state: &Rc<RefCell<State>>,
    ui: &AppWindow,
    target: ShortcutRecorderTarget,
    message: String,
) {
    match target {
        ShortcutRecorderTarget::Settings(id) => {
            state.borrow_mut().shortcut_recorder.error = Some((id, message));
            ui.set_shortcut_recording_preview(SharedString::default());
            refresh_settings_shortcut_model(state, ui);
        }
        ShortcutRecorderTarget::Palette(id) => {
            state.borrow_mut().shortcut_recorder.error = Some((id, message.clone()));
            ui.set_shortcut_recording_preview(SharedString::default());
            ui.set_palette_hint(SharedString::from(message));
        }
    }
}

fn wire_shortcut_recorder(ctx: &Ctx) {
    ctx.ui.on_start_shortcut_recording({
        let state = ctx.state.clone();
        let weak = ctx.ui.as_weak();
        move |raw_id| {
            let Some(ui) = weak.upgrade() else { return };
            if !ui.get_shortcuts_editable() || ui.get_blocking_modal_open() {
                return;
            }
            let Ok(idx) = usize::try_from(raw_id) else {
                return;
            };
            let Some(id) = ShortcutId::from_index(idx) else {
                return;
            };
            ui.invoke_focus_global_shortcuts();
            {
                let mut st = state.borrow_mut();
                st.shortcut_recorder.target = Some(ShortcutRecorderTarget::Settings(id));
                st.shortcut_recorder.error = None;
                st.global_shortcut_latch.clear();
            }
            ui.set_palette_recording_shortcut_id(-1);
            ui.set_recording_shortcut_id(raw_id);
            ui.set_shortcut_recording_preview(SharedString::default());
            refresh_settings_shortcut_model(&state, &ui);
        }
    });

    ctx.ui.on_start_palette_shortcut_recording({
        let state = ctx.state.clone();
        let weak = ctx.ui.as_weak();
        move |raw_id| {
            let Some(ui) = weak.upgrade() else { return };
            if !ui.get_shortcuts_editable()
                || ui.get_blocking_modal_open()
                || !ui.get_palette_open()
            {
                return;
            }
            let Ok(idx) = usize::try_from(raw_id) else {
                return;
            };
            let Some(id) = ShortcutId::from_index(idx) else {
                return;
            };
            {
                let mut st = state.borrow_mut();
                st.shortcut_recorder.target = Some(ShortcutRecorderTarget::Palette(id));
                st.shortcut_recorder.error = None;
                st.global_shortcut_latch.clear();
            }
            ui.set_recording_shortcut_id(-1);
            ui.set_palette_recording_shortcut_id(raw_id);
            ui.set_shortcut_recording_preview(SharedString::default());
            ui.set_palette_hint(SharedString::from(format!(
                "Press a new shortcut for '{}' (Esc cancels, Backspace unbinds)",
                id.label()
            )));
        }
    });

    ctx.ui.on_cancel_shortcut_recording({
        let state = ctx.state.clone();
        let weak = ctx.ui.as_weak();
        move || {
            let Some(ui) = weak.upgrade() else { return };
            cancel_recording_inner(&state, &ui, true);
        }
    });

    ctx.ui.on_shortcut_record_key_pressed({
        let store = ctx.config_store.clone();
        let state = ctx.state.clone();
        let weak = ctx.ui.as_weak();
        move |text, special, mods| {
            let Some(ui) = weak.upgrade() else {
                return false;
            };
            if ui.get_blocking_modal_open() {
                cancel_recording_inner(&state, &ui, false);
                return false;
            }
            let Some(target) = state.borrow().shortcut_recorder.target else {
                return false;
            };
            let id = target.id();

            if input::is_modifier_special(special) {
                let held = mods | input::modifier_bit_for_special(special);
                ui.set_shortcut_recording_preview(
                    input::format_held_modifiers_preview(held).into(),
                );
                return true;
            }

            let all_mods = mods
                & (input::MOD_CTRL | input::MOD_SHIFT | input::MOD_ALT | input::MOD_META);

            // Unmodified Escape cancels recording without mutating the binding
            // and swallows the matching Esc release cleanly (only for Settings,
            // since CommandPalette stays open outside `global-shortcuts`).
            if special == 4 {
                if all_mods == 0 {
                    cancel_recording_inner(&state, &ui, true);
                    if matches!(target, ShortcutRecorderTarget::Settings(_)) {
                        state.borrow_mut().global_shortcut_latch.arm_escape();
                    }
                } else {
                    set_recording_error(
                        &state,
                        &ui,
                        target,
                        ShortcutValidationError::EscapeReserved.to_string(),
                    );
                }
                return true;
            }

            // Unmodified Backspace / Delete unbinds optional shortcuts and
            // rejects unbinding essential actions (`CommandPalette`, `OpenSettings`).
            if matches!(special, 3 | 14) && all_mods == 0 {
                let res = state.borrow_mut().keymap.unbind(id);
                match res {
                    Ok(()) => {
                        persist(store.as_ref(), SettingKey::Shortcut(id), UNBOUND_VALUE);
                        cancel_recording_inner(&state, &ui, true);
                        if matches!(target, ShortcutRecorderTarget::Settings(_)) {
                            state.borrow_mut().global_shortcut_latch.arm_chord(
                                text.as_str(),
                                special,
                                mods,
                                false,
                            );
                        }
                        apply_keymap_to_ui(&state, &ui);
                    }
                    Err(ShortcutValidationError::EssentialCannotBeUnbound { label, .. }) => {
                        set_recording_error(
                            &state,
                            &ui,
                            target,
                            format!(
                                "'{label}' is essential and cannot be unbound — press a new shortcut or Esc to cancel."
                            ),
                        );
                    }
                    Err(err) => {
                        set_recording_error(&state, &ui, target, err.to_string());
                    }
                }
                return true;
            }

            if (mods & input::MOD_META) != 0 {
                set_recording_error(
                    &state,
                    &ui,
                    target,
                    ShortcutValidationError::MetaReserved.to_string(),
                );
                return true;
            }

            let Some(chord) = input::event_to_key_chord(text.as_str(), special, mods) else {
                set_recording_error(
                    &state,
                    &ui,
                    target,
                    "This key cannot be used as a shortcut — press another shortcut or Esc to cancel."
                        .to_owned(),
                );
                return true;
            };

            let res = state.borrow_mut().keymap.bind(id, chord);
            match res {
                Ok(()) => {
                    persist(
                        store.as_ref(),
                        SettingKey::Shortcut(id),
                        &chord.to_string(),
                    );
                    cancel_recording_inner(&state, &ui, true);
                    if matches!(target, ShortcutRecorderTarget::Settings(_)) {
                        state.borrow_mut().global_shortcut_latch.arm_chord(
                            text.as_str(),
                            special,
                            mods,
                            false,
                        );
                    }
                    apply_keymap_to_ui(&state, &ui);
                }
                Err(err) => {
                    set_recording_error(&state, &ui, target, err.to_string());
                }
            }
            true
        }
    });

    ctx.ui.on_shortcut_record_key_released({
        let state = ctx.state.clone();
        let weak = ctx.ui.as_weak();
        move |_text, special, mods| {
            let Some(ui) = weak.upgrade() else {
                return false;
            };
            if state.borrow().shortcut_recorder.target.is_none() {
                return false;
            }
            if input::is_modifier_special(special) {
                let remaining = mods & !input::modifier_bit_for_special(special);
                ui.set_shortcut_recording_preview(
                    input::format_held_modifiers_preview(remaining).into(),
                );
            }
            true
        }
    });

    ctx.ui.on_reset_shortcut({
        let store = ctx.config_store.clone();
        let state = ctx.state.clone();
        let weak = ctx.ui.as_weak();
        move |raw_id| {
            let Some(ui) = weak.upgrade() else { return };
            if !ui.get_shortcuts_editable() {
                return;
            }
            let Ok(idx) = usize::try_from(raw_id) else {
                return;
            };
            let Some(id) = ShortcutId::from_index(idx) else {
                return;
            };
            let res = state.borrow_mut().keymap.reset(id);
            match res {
                Ok(()) => {
                    persist(store.as_ref(), SettingKey::Shortcut(id), "");
                    let clear_rec = state
                        .borrow()
                        .shortcut_recorder
                        .target
                        .is_some_and(|t| t.id() == id);
                    if clear_rec {
                        cancel_recording_inner(&state, &ui, true);
                    } else {
                        let mut st = state.borrow_mut();
                        if st
                            .shortcut_recorder
                            .error
                            .as_ref()
                            .is_some_and(|(err_id, _)| *err_id == id)
                        {
                            st.shortcut_recorder.error = None;
                        }
                    }
                    apply_keymap_to_ui(&state, &ui);
                }
                Err(err) => {
                    state.borrow_mut().shortcut_recorder.error = Some((id, err.to_string()));
                    refresh_settings_shortcut_model(&state, &ui);
                }
            }
        }
    });

    ctx.ui.on_reset_all_shortcuts({
        let store = ctx.config_store.clone();
        let state = ctx.state.clone();
        let weak = ctx.ui.as_weak();
        move || {
            let Some(ui) = weak.upgrade() else { return };
            if !ui.get_shortcuts_editable() {
                return;
            }
            cancel_recording_inner(&state, &ui, true);
            state.borrow_mut().keymap.reset_all();
            let mut updates: Vec<(&'static str, &str)> = Vec::new();
            for id in ShortcutId::ALL {
                let key = SettingKey::Shortcut(id).as_str();
                if matches!(store.get_value(key), Ok(Some(ref val)) if !val.is_empty()) {
                    updates.push((key, ""));
                }
            }
            if !updates.is_empty()
                && let Err(error) = store.set_values(&updates)
            {
                tracing::warn!(%error, "failed to reset shortcuts in config store");
            }
            apply_keymap_to_ui(&state, &ui);
        }
    });
}

fn wire_settings_page_closed(ctx: &Ctx) {
    ctx.ui.on_settings_page_closed({
        let weak = ctx.ui.as_weak();
        move || {
            if let Some(ui) = weak.upgrade() {
                tabs::defer_focus_active_session(&ui);
            }
        }
    });
}

pub(super) fn set_theme_mode(store: &dyn AppConfigStore, ui: &AppWindow, mode: ThemeMode) {
    ui.invoke_apply_theme_mode(theme_index(mode));
    persist(store, SettingKey::Theme, mode.as_str());
}

pub(super) fn set_density(store: &dyn AppConfigStore, ui: &AppWindow, density: Density) {
    ui.set_density(density_index(density));
    persist(store, SettingKey::Density, density.as_str());
}

pub(super) fn set_terminal_theme(
    store: &dyn AppConfigStore,
    state: &Rc<RefCell<State>>,
    ui: &AppWindow,
    theme: TerminalTheme,
) {
    ui.set_settings_terminal_theme(terminal_theme_index(theme));
    persist(store, SettingKey::TerminalTheme, theme.as_str());
    state.borrow_mut().terminal_theme = theme;
    sessions::apply_terminal_theme_to_all(state, ui);
}

pub(super) fn set_font_size(
    store: &dyn AppConfigStore,
    state: &Rc<RefCell<State>>,
    ui: &AppWindow,
    value: i32,
) {
    let clamped = value.clamp(cm_core::MIN_FONT_SIZE, cm_core::MAX_FONT_SIZE);
    ui.set_settings_font_size(clamped);
    persist(store, SettingKey::FontSize, &clamped.to_string());
    {
        let mut st = state.borrow_mut();
        st.font_size_px = clamped as f32;
        let scale = st.scale;
        for tab in &mut st.tabs {
            for pane in tab.panes_iter_mut() {
                pane.renderer.set_scale(clamped as f32, scale);
            }
        }
    }
    tabs::apply_settled_resize(state, ui);
}

pub(super) fn set_always_show_scrollbar(store: &dyn AppConfigStore, ui: &AppWindow, value: bool) {
    ui.set_settings_always_show_scrollbar(value);
    persist(
        store,
        SettingKey::AlwaysShowScrollbar,
        if value { "true" } else { "false" },
    );
}

pub(super) fn set_plain_copy_paste(
    store: &dyn AppConfigStore,
    state: &Rc<RefCell<State>>,
    ui: &AppWindow,
    value: bool,
) {
    ui.set_settings_plain_copy_paste(value);
    state.borrow_mut().plain_copy_paste_shortcuts = value;
    persist(
        store,
        SettingKey::PlainCopyPasteShortcuts,
        if value { "true" } else { "false" },
    );
}

pub(super) fn set_copy_on_select(
    store: &dyn AppConfigStore,
    state: &Rc<RefCell<State>>,
    ui: &AppWindow,
    value: bool,
) {
    ui.set_settings_copy_on_select(value);
    state.borrow_mut().copy_on_select = value;
    persist(
        store,
        SettingKey::CopyOnSelect,
        if value { "true" } else { "false" },
    );
}

pub(super) fn set_confirm_close_active_tab(
    store: &dyn AppConfigStore,
    state: &Rc<RefCell<State>>,
    ui: &AppWindow,
    value: bool,
) {
    ui.set_settings_confirm_close_active_tab(value);
    state.borrow_mut().confirm_close_active_tab = value;
    persist(
        store,
        SettingKey::ConfirmCloseActiveTab,
        if value { "true" } else { "false" },
    );
}

pub(super) fn set_confirm_quit_active_connections(
    store: &dyn AppConfigStore,
    state: &Rc<RefCell<State>>,
    ui: &AppWindow,
    value: bool,
) {
    ui.set_settings_confirm_quit_active_connections(value);
    state.borrow_mut().confirm_quit_active_connections = value;
    persist(
        store,
        SettingKey::ConfirmQuitActiveConnections,
        if value { "true" } else { "false" },
    );
}

fn wire_theme_changed(ctx: &Ctx) {
    ctx.ui.on_theme_changed({
        let store = ctx.config_store.clone();
        let weak = ctx.ui.as_weak();
        move |index| {
            let mode = theme_from_index(index);
            if let Some(ui) = weak.upgrade() {
                set_theme_mode(store.as_ref(), &ui, mode);
            } else {
                persist(store.as_ref(), SettingKey::Theme, mode.as_str());
            }
        }
    });
}

fn wire_density_changed(ctx: &Ctx) {
    ctx.ui.on_density_changed({
        let store = ctx.config_store.clone();
        move |index| {
            persist(
                store.as_ref(),
                SettingKey::Density,
                density_from_index(index).as_str(),
            );
        }
    });
}

fn wire_accent_changed(ctx: &Ctx) {
    ctx.ui.on_accent_changed({
        let store = ctx.config_store.clone();
        let weak = ctx.ui.as_weak();
        move |index| {
            persist(
                store.as_ref(),
                SettingKey::AccentColor,
                accent_from_index(index).as_str(),
            );
            if let Some(ui) = weak.upgrade() {
                ui.invoke_apply_accent_index(index);
            }
        }
    });
}

fn wire_terminal_theme_changed(ctx: &Ctx) {
    ctx.ui.on_settings_terminal_theme_changed({
        let store = ctx.config_store.clone();
        let state = ctx.state.clone();
        let weak = ctx.ui.as_weak();
        move |index| {
            let theme = terminal_theme_from_index(index);
            if let Some(ui) = weak.upgrade() {
                set_terminal_theme(store.as_ref(), &state, &ui, theme);
            } else {
                persist(store.as_ref(), SettingKey::TerminalTheme, theme.as_str());
                state.borrow_mut().terminal_theme = theme;
            }
        }
    });
}

fn wire_settings_font_family_changed(ctx: &Ctx) {
    ctx.ui.on_settings_font_family_changed({
        let store = ctx.config_store.clone();
        let state = ctx.state.clone();
        let weak = ctx.ui.as_weak();
        move |family| {
            let requested = family.to_string();
            let (effective, selected_index) = {
                let mut state = state.borrow_mut();
                let mut effective = state.fonts.resolve_family(&requested);
                for tab in &mut state.tabs {
                    for pane in tab.panes_iter_mut() {
                        effective = pane.renderer.set_preferred_family(&effective).to_owned();
                    }
                }
                state.font_family.clone_from(&effective);
                let selected_index = state
                    .fonts
                    .available_monospace_families()
                    .iter()
                    .position(|candidate| candidate == &effective)
                    .unwrap_or(0) as i32;
                (effective, selected_index)
            };
            if let Some(ui) = weak.upgrade() {
                ui.set_settings_font_family(effective.as_str().into());
                ui.set_settings_font_family_index(selected_index);
                tabs::apply_settled_resize(&state, &ui);
            }
            persist(store.as_ref(), SettingKey::FontFamily, &effective);
        }
    });
}

fn wire_settings_font_size_changed(ctx: &Ctx) {
    ctx.ui.on_settings_font_size_changed({
        let store = ctx.config_store.clone();
        let state = ctx.state.clone();
        let weak = ctx.ui.as_weak();
        move |value| {
            if let Some(ui) = weak.upgrade() {
                set_font_size(store.as_ref(), &state, &ui, value);
            } else {
                let clamped = value.clamp(cm_core::MIN_FONT_SIZE, cm_core::MAX_FONT_SIZE);
                persist(store.as_ref(), SettingKey::FontSize, &clamped.to_string());
                state.borrow_mut().font_size_px = clamped as f32;
            }
        }
    });
}

fn wire_scrollback_limit_changed(ctx: &Ctx) {
    ctx.ui.on_settings_scrollback_limit_changed({
        let store = ctx.config_store.clone();
        let state = ctx.state.clone();
        let weak = ctx.ui.as_weak();
        move |raw| {
            let parsed = raw
                .trim()
                .parse::<usize>()
                .ok()
                .filter(|value| *value <= cm_core::MAX_SCROLLBACK_LIMIT);
            let Some(value) = parsed else {
                if let Some(ui) = weak.upgrade() {
                    ui.set_settings_scrollback_limit(
                        state.borrow().scrollback_limit.to_string().into(),
                    );
                }
                tracing::warn!(
                    value = %raw,
                    "scrollback limit must be between 0 and {}",
                    cm_core::MAX_SCROLLBACK_LIMIT,
                );
                return;
            };
            persist(
                store.as_ref(),
                SettingKey::ScrollbackLimit,
                &value.to_string(),
            );
            state.borrow_mut().scrollback_limit = value;
            if let Some(ui) = weak.upgrade() {
                ui.set_settings_scrollback_limit(value.to_string().into());
            }
        }
    });
}

fn wire_settings_shell_path_changed(ctx: &Ctx) {
    ctx.ui.on_settings_shell_path_changed({
        let store = ctx.config_store.clone();
        let state = ctx.state.clone();
        move |value| {
            persist(store.as_ref(), SettingKey::Command, value.as_str());
            state.borrow_mut().local_settings.program =
                (!value.is_empty()).then(|| value.to_string());
        }
    });
}

fn wire_always_show_scrollbar_changed(ctx: &Ctx) {
    ctx.ui.on_settings_always_show_scrollbar_changed({
        let store = ctx.config_store.clone();
        let weak = ctx.ui.as_weak();
        move |value| {
            persist(
                store.as_ref(),
                SettingKey::AlwaysShowScrollbar,
                if value { "true" } else { "false" },
            );
            if let Some(ui) = weak.upgrade() {
                ui.set_settings_always_show_scrollbar(value);
            }
        }
    });
}

fn wire_settings_shell_args_changed(ctx: &Ctx) {
    ctx.ui.on_settings_shell_args_changed({
        let store = ctx.config_store.clone();
        let state = ctx.state.clone();
        move |value| {
            persist(store.as_ref(), SettingKey::CommandArgs, value.as_str());
            state.borrow_mut().local_settings.args = split_args(value.as_str());
        }
    });
}

fn wire_settings_shell_cwd_changed(ctx: &Ctx) {
    ctx.ui.on_settings_shell_cwd_changed({
        let store = ctx.config_store.clone();
        let state = ctx.state.clone();
        move |value| {
            persist(store.as_ref(), SettingKey::WorkingDirectory, value.as_str());
            state.borrow_mut().local_settings.working_dir =
                (!value.is_empty()).then(|| value.to_string());
        }
    });
}

macro_rules! wire_bool_setting {
    ($fn_name:ident, $callback:ident, $key:expr, $field:ident) => {
        fn $fn_name(ctx: &Ctx) {
            ctx.ui.$callback({
                let store = ctx.config_store.clone();
                let state = ctx.state.clone();
                move |value| {
                    persist(store.as_ref(), $key, if value { "true" } else { "false" });
                    state.borrow_mut().$field = value;
                }
            });
        }
    };
}

wire_bool_setting!(
    wire_plain_copy_paste_changed,
    on_settings_plain_copy_paste_changed,
    SettingKey::PlainCopyPasteShortcuts,
    plain_copy_paste_shortcuts
);
wire_bool_setting!(
    wire_copy_on_select_changed,
    on_settings_copy_on_select_changed,
    SettingKey::CopyOnSelect,
    copy_on_select
);
wire_bool_setting!(
    wire_confirm_close_active_tab_changed,
    on_settings_confirm_close_active_tab_changed,
    SettingKey::ConfirmCloseActiveTab,
    confirm_close_active_tab
);
wire_bool_setting!(
    wire_confirm_quit_active_connections_changed,
    on_settings_confirm_quit_active_connections_changed,
    SettingKey::ConfirmQuitActiveConnections,
    confirm_quit_active_connections
);
wire_bool_setting!(
    wire_auto_accept_ssh_host_keys_changed,
    on_settings_auto_accept_ssh_host_keys_changed,
    SettingKey::AutoAcceptSshHostKeys,
    auto_accept_ssh_host_keys
);
wire_bool_setting!(
    wire_auto_accept_rdp_certificates_changed,
    on_settings_auto_accept_rdp_certificates_changed,
    SettingKey::AutoAcceptRdpCertificates,
    auto_accept_rdp_certificates
);

fn wire_startup_behavior_changed(ctx: &Ctx) {
    ctx.ui.on_startup_behavior_changed({
        let store = ctx.config_store.clone();
        move |index| {
            persist(
                store.as_ref(),
                SettingKey::Startup,
                startup_from_index(index).as_str(),
            );
        }
    });
}

fn wire_open_config(ctx: &Ctx) {
    ctx.ui.on_settings_open_config({
        let store = ctx.config_store.clone();
        let path = ctx.config_path.clone();
        let io = ctx.state.borrow().io.clone();
        move || {
            let result = store
                .document_text()
                .and_then(|document| store.replace_document(&document))
                .map_err(|error| error.to_string())
                .and_then(|()| {
                    cm_platform::open_path(path.clone()).map_err(|error| error.to_string())
                });
            if let Err(error) = result {
                io.push_toast(format!("Could not open config: {error}"), 3);
            }
        }
    });
}

fn wire_reload_config(ctx: &Ctx) {
    ctx.ui.on_settings_reload_config({
        let store = ctx.config_store.clone();
        let state = ctx.state.clone();
        let app_state = ctx.app_state.clone();
        let weak = ctx.ui.as_weak();
        let io = ctx.state.borrow().io.clone();
        move || match SettingsService::new(store.as_ref()).load_with_warnings() {
            Ok(loaded) => {
                let Some(ui) = weak.upgrade() else { return };
                let machine = cm_core::AppStateService::new(app_state.as_ref())
                    .load()
                    .unwrap_or_default();
                apply_settings_to_ui(&loaded.settings, &machine, &ui);
                apply_settings_to_runtime(&state, &ui, &loaded.settings);
                #[cfg(feature = "agent-mode")]
                apply_agent_mode_to_ui(store.as_ref(), state.borrow().agent_mode.as_ref(), &ui);
                for warning in &loaded.warnings {
                    tracing::warn!(
                        key = warning.key.as_str(),
                        value = %warning.value,
                        "invalid config value, using default: {}",
                        warning.message
                    );
                }
                let message = if loaded.warnings.is_empty() {
                    "Configuration reloaded".to_owned()
                } else {
                    format!(
                        "Configuration reloaded with {} warning(s)",
                        loaded.warnings.len()
                    )
                };
                io.push_toast(message, if loaded.warnings.is_empty() { 1 } else { 2 });
            }
            Err(error) => io.push_toast(format!("Could not reload config: {error}"), 3),
        }
    });
}

fn wire_copy_build_info(ctx: &Ctx) {
    ctx.ui.on_settings_copy_build_info({
        let state = ctx.state.clone();
        let weak = ctx.ui.as_weak();
        move || {
            let Some(ui) = weak.upgrade() else { return };
            let details = ui.get_settings_build_details().to_string();
            if details.is_empty() {
                return;
            }
            let mut state = state.borrow_mut();
            let replaced = state.sys_clipboard.submit_write(
                crate::clipboard::ClipboardWritePurpose::UiTextCopy,
                crate::clipboard::ClipboardWrite::Text(details),
            );
            if let Some(replaced) = replaced {
                sessions::handle_replaced_clipboard_write(&mut state, &replaced);
            }
            state.wake_redraw();
        }
    });
}

fn split_args(value: &str) -> Vec<String> {
    value.split_whitespace().map(str::to_owned).collect()
}

pub(super) fn local_settings_from_app(settings: &AppSettings) -> LocalSettings {
    LocalSettings {
        program: (!settings.command.is_empty()).then(|| settings.command.clone()),
        args: split_args(&settings.command_args),
        working_dir: (!settings.working_directory.is_empty())
            .then(|| settings.working_directory.clone()),
        env: Vec::new(),
    }
}

pub(super) fn apply_settings_to_ui(settings: &AppSettings, state: &AppState, ui: &AppWindow) {
    ui.set_theme_mode(theme_index(settings.theme));
    ui.set_density(density_index(settings.density));
    ui.set_accent_index(accent_index(settings.accent_color));
    ui.set_settings_terminal_theme(terminal_theme_index(settings.terminal_theme));
    ui.set_terminal_background(util::terminal_theme_for(ui).bg_brush());
    ui.set_settings_font_size(settings.font_size);
    ui.set_settings_scrollback_limit(settings.scrollback_limit.to_string().into());
    ui.set_settings_always_show_scrollbar(settings.always_show_scrollbar);
    ui.set_settings_shell_path(settings.command.as_str().into());
    ui.set_settings_shell_args(settings.command_args.as_str().into());
    ui.set_settings_shell_cwd(settings.working_directory.as_str().into());
    ui.set_settings_plain_copy_paste(settings.plain_copy_paste_shortcuts);
    ui.set_settings_copy_on_select(settings.copy_on_select);
    ui.set_settings_confirm_close_active_tab(settings.confirm_close_active_tab);
    ui.set_settings_confirm_quit_active_connections(settings.confirm_quit_active_connections);
    ui.set_settings_auto_accept_ssh_host_keys(settings.auto_accept_ssh_host_keys);
    ui.set_settings_auto_accept_rdp_certificates(settings.auto_accept_rdp_certificates);
    ui.set_settings_auto_check_updates(settings.auto_check_updates);
    ui.set_settings_auto_download_updates(settings.auto_download_updates);
    ui.set_settings_update_channel(
        if settings.update_channel == Some(cm_core::UpdateChannel::Dev) {
            1
        } else {
            0
        },
    );
    ui.set_startup_behavior(startup_index(settings.startup));
    ui.set_render_backend(render_backend_index(settings.renderer_backend));
    if state.active_panel == 2 {
        ui.set_active_panel(0);
        ui.set_settings_page_open(true);
    } else {
        ui.set_active_panel(state.active_panel.clamp(0, 1));
    }
    ui.set_sidebar_collapsed(state.sidebar_collapsed);
    ui.set_sidebar_width(util::clamp_sidebar_width(state.side_panel_width));

    ui.invoke_apply_theme_mode(theme_index(settings.theme));
    ui.invoke_apply_accent_index(accent_index(settings.accent_color));
}

fn apply_settings_to_runtime(state: &Rc<RefCell<State>>, ui: &AppWindow, settings: &AppSettings) {
    {
        let mut state = state.borrow_mut();
        state.font_size_px = settings.font_size as f32;
        state.local_settings = local_settings_from_app(settings);
        state.plain_copy_paste_shortcuts = settings.plain_copy_paste_shortcuts;
        state.copy_on_select = settings.copy_on_select;
        state.confirm_close_active_tab = settings.confirm_close_active_tab;
        state.confirm_quit_active_connections = settings.confirm_quit_active_connections;
        state.auto_accept_ssh_host_keys = settings.auto_accept_ssh_host_keys;
        state.auto_accept_rdp_certificates = settings.auto_accept_rdp_certificates;
        state.terminal_theme = settings.terminal_theme;
        state.scrollback_limit = settings.scrollback_limit;
        state.keymap = settings.keymap.clone();

        let effective = state.fonts.resolve_family(&settings.font_family);
        state.font_family.clone_from(&effective);
        let scale = state.scale;
        let size = state.font_size_px;
        for tab in &mut state.tabs {
            for pane in tab.panes_iter_mut() {
                pane.renderer.set_preferred_family(&effective);
                pane.renderer.set_scale(size, scale);
            }
        }
    }
    cancel_recording_inner(state, ui, false);
    apply_keymap_to_ui(state, ui);
    apply_terminal_font_settings_to_ui(&state.borrow(), ui);
    sessions::apply_terminal_theme_to_all(state, ui);
    tabs::apply_settled_resize(state, ui);
}

pub(super) fn apply_terminal_font_settings_to_ui(state: &State, ui: &AppWindow) {
    let available = state.fonts.available_monospace_families();
    let families = available
        .iter()
        .map(|family| SharedString::from(family.as_str()))
        .collect::<Vec<_>>();
    let selected_index = available
        .iter()
        .position(|family| family == &state.font_family)
        .unwrap_or(0) as i32;

    ui.set_settings_font_families(ModelRc::new(VecModel::from(families)));
    ui.set_settings_font_family(state.font_family.as_str().into());
    ui.set_settings_font_family_index(selected_index);
}
