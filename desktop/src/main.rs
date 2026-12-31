#![forbid(unsafe_code)]
#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]
use auditglass_desktop::{app::Workbench, egui, icon};
#[cfg(windows)]
fn windows_wgpu() -> eframe::WgpuConfiguration {
    let mut config = eframe::WgpuConfiguration::default();
    if let eframe::egui_wgpu::WgpuSetup::CreateNew(setup) = &mut config.wgpu_setup {
        setup.instance_descriptor.backends = eframe::wgpu::Backends::DX12;
    }
    config
}

fn main() -> eframe::Result {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let smoke = args.len() == 1 && args[0] == "--smoke";
    let demo = args.len() == 1 && args[0] == "--demo";
    let options = eframe::NativeOptions {
        #[cfg(not(windows))]
        renderer: eframe::Renderer::Glow,
        #[cfg(windows)]
        renderer: eframe::Renderer::Wgpu,
        #[cfg(windows)]
        wgpu_options: windows_wgpu(),
        viewport: egui::ViewportBuilder::default()
            .with_title("AuditGlass — local evidence workbench")
            .with_icon(icon::window_icon())
            .with_inner_size([1220.0, 800.0])
            .with_min_inner_size([860.0, 600.0]),
        ..Default::default()
    };
    let result = eframe::run_native(
        "AuditGlass",
        options,
        Box::new(move |cc| {
            let app = Workbench::new(&cc.egui_ctx, demo, smoke);
            if smoke && !app.smoke_ready() {
                return Err(std::io::Error::other(
                    "native smoke could not initialize demo evidence",
                )
                .into());
            }
            Ok(Box::new(app))
        }),
    );
    // Windows GUI subsystem has no reliable attached stderr. In smoke mode only,
    // persist a new diagnostic file for CI instead of suppressing renderer errors.
    if smoke && let Err(error) = &result {
        use std::io::Write;
        if let Ok(mut file) = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open("auditglass-smoke-error.txt")
        {
            let _ = writeln!(file, "{error:?}");
        }
    }
    result
}
