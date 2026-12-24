#![deny(unsafe_code)] // not `forbid`: the code Slint generates opts out
mod controller;
mod palette;

slint::include_modules!();

use controller::{Cmd, Controller};
use core_engine::config::Config;
use slint::{ComponentHandle, ModelRc, VecModel};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = Config::default_path().ok_or("no home directory")?;
    let config = Config::load(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let rt = tokio::runtime::Runtime::new()?;
    let ui = MainWindow::new()?;
    let app = ui.global::<App>();
    app.set_setup(!platform_linux::service::installed());
    app.set_accents(ModelRc::new(VecModel::from(palette::ACCENTS.map(|c| slint::Color::from_argb_encoded(0xFF00_0000 | c)).to_vec())));

    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    // The receiver only goes away when the program ends.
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
        on_save_profile(i, name, strategy, domains) => Cmd::SaveProfile(usize::try_from(i).ok(), name.into(), strategy.into(), domains.into());
        on_delete_profile(i) => Cmd::DeleteProfile(i as usize);
        on_benchmark() => Cmd::Benchmark;
        on_use_dns(s) => Cmd::UseDns(s.into());
        on_add_dns(s) => Cmd::AddDns(s.into());
        on_remove_dns(s) => Cmd::RemoveDns(s.into());
        on_scan() => Cmd::Scan;
        on_cancel_scan() => Cmd::CancelScan;
        on_add_site(s) => Cmd::AddSite(s.into());
        on_remove_site(s) => Cmd::RemoveSite(s.into());
        on_set_accent(c) => Cmd::SetAccent(palette::to_hex(c));
    }
    rt.spawn(Controller::new(config, path, ui.as_weak(), tx).run(rx));
    ui.run()?;
    // An unfinished setup ends with the pipe to its helper. The service is not affected.
    rt.shutdown_timeout(std::time::Duration::from_secs(1));
    Ok(())
}
