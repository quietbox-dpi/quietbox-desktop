#![cfg_attr(all(target_os = "windows", not(debug_assertions)), windows_subsystem = "windows")]
#![deny(unsafe_code)] // not `forbid`: the code Slint generates opts out
mod controller;
mod i18n;
mod palette;
mod reveal;
mod shape;
mod update;

#[cfg(target_os = "linux")]
pub(crate) use platform_linux as platform;
#[cfg(target_os = "windows")]
pub(crate) use platform_windows as platform;

slint::include_modules!();

use controller::{Cmd, Controller};
use core_engine::config::Config;
use slint::{ComponentHandle, Model, ModelRc, VecModel, winit_030::{EventResult, WinitWindowAccessor, winit::event::{ElementState, WindowEvent}}};
use std::path::PathBuf;

fn config_path() -> Option<PathBuf> {
    let var = |k| std::env::var_os(k).filter(|v| !v.is_empty()).map(PathBuf::from);
    let base = if cfg!(windows) {
        var("APPDATA")
    } else {
        var("XDG_CONFIG_HOME").or_else(|| var("HOME").map(|h| h.join(".config")))
    };
    base.map(|b| b.join("quietbox/config.toml"))
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = config_path().ok_or_else(|| i18n::tr!("ev dizini bulunamadı", "home directory not found", "домашняя папка не найдена"))?;
    let config = Config::load(&path).map_err(|e| format!("{}: {}", path.display(), i18n::error(e)))?;
    let rt = tokio::runtime::Runtime::new()?;
    let ui = MainWindow::new()?;
    // Wayland takes the icon from the desktop entry of this name, which Flatpak renames
    slint::set_xdg_app_id(std::env::var("QUIETBOX_APP_ID").unwrap_or_else(|_| "quietbox".into()))?;
    // not left to Slint, which would show Turkish, the language of the source, for any it does not have
    slint::select_bundled_translation(match i18n::lang() {
        i18n::Lang::Tr => "",
        i18n::Lang::En => "en",
        i18n::Lang::Ru => "ru",
    })?;
    // before the window shows, or its first frames have the wrong colours
    controller::apply_theme(&ui, palette::parse(&config.accent), &config.theme);
    ui.global::<Motion>().set_on(!controller::no_motion(&path).exists());
    let weak = ui.as_weak();
    ui.window().on_winit_window_event(move |_, event| {
        match event {
            WindowEvent::Focused(focused) => {
                if let Some(ui) = weak.upgrade() {
                    ui.global::<Motion>().set_focused(*focused);
                }
            }
            WindowEvent::CursorMoved { position, .. } => reveal::pointer_moved(position.x, position.y),
            WindowEvent::MouseInput { state: ElementState::Pressed, .. } => reveal::pointer_pressed(),
            _ => {}
        }
        EventResult::Propagate
    });
    shape::install(&ui);
    let app = ui.global::<App>();
    app.set_setup(!platform::service::installed());
    app.set_version(update::VERSION.into());
    app.set_backend(platform::BACKEND_NAME.into());
    app.set_accents(ModelRc::new(VecModel::from(palette::ACCENTS.map(|c| slint::Color::from_argb_encoded(0xFF00_0000 | c)).to_vec())));

    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    macro_rules! on {
        ($($setter:ident($($arg:ident),*) => $cmd:expr;)*) => {$({
            let tx = tx.clone();
            app.$setter(move |$($arg),*| { let _ = tx.send($cmd); });
        })*};
    }
    on! {
        on_toggle() => Cmd::Toggle;
        on_open_setup() => Cmd::OpenSetup;
        on_uninstall() => Cmd::Uninstall;
        on_dismiss() => Cmd::Dismiss;
        on_select_profile(i) => Cmd::SelectProfile(i as usize);
        on_save_profile(i, name, strategy, domains) => Cmd::SaveProfile(usize::try_from(i).ok(), name.into(), strategy.into(), domains.iter().collect::<Vec<_>>().join(" "));
        on_delete_profile(i) => Cmd::DeleteProfile(i as usize);
        on_benchmark() => Cmd::Benchmark;
        on_use_dns(s) => Cmd::UseDns(s.into());
        on_add_dns(s) => Cmd::AddDns(s.into());
        on_remove_dns(s) => Cmd::RemoveDns(s.into());
        on_scan() => Cmd::Scan;
        on_cancel_scan() => Cmd::CancelScan;
        on_add_site(s) => Cmd::AddSite(s.into());
        on_toggle_category(i) => Cmd::ToggleCategory(i as usize);
        on_toggle_site(s) => Cmd::ToggleSite(s.into());
        on_remove_site(s) => Cmd::RemoveSite(s.into());
        on_set_accent(c) => Cmd::SetAccent(palette::to_hex(c));
        on_set_accent_hex(s) => Cmd::SetAccent(s.into());
        on_set_theme(s) => Cmd::SetTheme(s.into());
        on_set_motion(on) => Cmd::SetMotion(on);
        on_set_updates(on) => Cmd::SetUpdates(on);
        on_check_now() => Cmd::CheckNow;
        on_hide_update() => Cmd::HideUpdate;
    }
    app.on_with_domains(|list, text| ModelRc::new(VecModel::from(controller::with_domains(list.iter().collect(), &text))));
    rt.spawn(Controller::new(config, path, ui.as_weak(), tx).run(rx));
    ui.run()?;
    // An unfinished setup ends with the pipe to its helper. The service is not affected.
    rt.shutdown_timeout(std::time::Duration::from_secs(1));
    Ok(())
}
