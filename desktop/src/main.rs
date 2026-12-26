#![forbid(unsafe_code)]
#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]
use auditglass_desktop::{app::Workbench, egui};
fn main() -> eframe::Result {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let smoke = args.len() == 1 && args[0] == "--smoke";
    let demo = args.len() == 1 && args[0] == "--demo";
    let options = eframe::NativeOptions {
        renderer: eframe::Renderer::Glow,
        viewport: egui::ViewportBuilder::default()
            .with_title("AuditGlass — local evidence workbench")
            .with_inner_size([1220.0, 800.0])
            .with_min_inner_size([860.0, 600.0]),
        ..Default::default()
    };
    eframe::run_native(
        "AuditGlass",
        options,
        Box::new(move |cc| Ok(Box::new(Workbench::new(&cc.egui_ctx, demo, smoke)))),
    )
}
