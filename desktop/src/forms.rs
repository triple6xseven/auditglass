//! Native, operator-driven forms. Rendering never reads artifacts: a Job is
//! created only by clicking an enabled action, and only the worker opens files.

use crate::model::Job;
use eframe::egui::{self, Button, RichText, TextEdit, Ui};
use std::path::PathBuf;

#[derive(Copy, Clone, PartialEq, Eq, Default)]
pub enum Page {
    #[default]
    Audit,
    Compare,
    Integrity,
}

impl Page {
    pub const ALL: [Self; 3] = [Self::Audit, Self::Compare, Self::Integrity];

    pub const fn name(self) -> &'static str {
        match self {
            Self::Audit => "Audit",
            Self::Compare => "Compare",
            Self::Integrity => "Integrity",
        }
    }

    pub const fn description(self) -> &'static str {
        match self {
            Self::Audit => "Review local evidence and produce a structured report.",
            Self::Compare => "Compare two local snapshots of observations.",
            Self::Integrity => "Create or verify an exact-byte SHA-256 receipt.",
        }
    }
}

#[derive(Default)]
pub struct Forms {
    pub case_id: String,
    pub headers: String,
    pub browser: String,
    pub indicators: String,
    pub advisories: String,
    pub before: String,
    pub after: String,
    pub report: String,
    pub expected: String,
    picker_notice: Option<&'static str>,
}

// Empty optional fields are absent. Do not silently trim or normalize a
// supplied filename; a leading/trailing space can be a valid path component.
fn path_text(value: &str) -> Result<Option<&str>, &'static str> {
    if value.trim().is_empty() {
        return Ok(None);
    }
    if value.chars().any(char::is_control) {
        return Err("File paths must not contain control characters.");
    }
    if value.contains("://") || value.starts_with(r"\\") || value.starts_with("//") {
        return Err("Choose a local file, not a URL or network/device path.");
    }
    Ok(Some(value))
}

fn optional_path(value: &str) -> Result<Option<PathBuf>, &'static str> {
    Ok(path_text(value)?.map(PathBuf::from))
}

fn required_path_text(value: &str) -> Result<&str, &'static str> {
    path_text(value)?.ok_or("Select a local input file.")
}

fn required_path(value: &str) -> Result<PathBuf, &'static str> {
    Ok(PathBuf::from(required_path_text(value)?))
}

fn valid_digest(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

impl Forms {
    fn audit_ready(&self) -> Result<(), &'static str> {
        auditglass::scope::validate_case_id(&self.case_id)?;
        let mut present = false;
        for value in [
            &self.headers,
            &self.browser,
            &self.indicators,
            &self.advisories,
        ] {
            present |= path_text(value)?.is_some();
        }
        if !present {
            return Err("Select at least one local evidence file.");
        }
        Ok(())
    }

    fn compare_ready(&self) -> Result<(), &'static str> {
        required_path_text(&self.before)?;
        required_path_text(&self.after)?;
        Ok(())
    }

    fn receipt_ready(&self) -> Result<(), &'static str> {
        required_path_text(&self.report)?;
        Ok(())
    }

    fn verify_ready(&self) -> Result<(), &'static str> {
        self.receipt_ready()?;
        if !valid_digest(&self.expected) {
            return Err("Enter exactly 64 hexadecimal SHA-256 digits.");
        }
        Ok(())
    }

    fn audit_job(&self) -> Result<Job, &'static str> {
        self.audit_ready()?;
        Ok(Job::Audit {
            case_id: self.case_id.clone(),
            headers: optional_path(&self.headers)?,
            browser: optional_path(&self.browser)?,
            indicators: optional_path(&self.indicators)?,
            advisories: optional_path(&self.advisories)?,
        })
    }

    fn compare_job(&self) -> Result<Job, &'static str> {
        Ok(Job::Compare {
            before: required_path(&self.before)?,
            after: required_path(&self.after)?,
        })
    }

    fn receipt_job(&self) -> Result<Job, &'static str> {
        Ok(Job::Receipt {
            report: required_path(&self.report)?,
        })
    }

    fn verify_job(&self) -> Result<Job, &'static str> {
        self.verify_ready()?;
        Ok(Job::Verify {
            report: required_path(&self.report)?,
            expected: self.expected.clone(),
        })
    }
}

fn choose_file(value: &mut String, notice: &mut Option<&'static str>) {
    // Native dialog is opened only through an explicit Browse click.
    if let Some(path) = rfd::FileDialog::new()
        .set_title("Select local evidence file")
        .pick_file()
    {
        if let Some(text) = path.to_str() {
            match path_text(text) {
                Ok(Some(_)) => {
                    *value = text.to_owned();
                    *notice = None;
                }
                Ok(None) => *notice = Some("The chosen file path was empty."),
                Err(e) => *notice = Some(e),
            }
        } else {
            // Avoid lossy conversion: replacement characters could name
            // an entirely different file on the original filesystem.
            *notice = Some("The selected filename is not representable as Unicode text.");
        }
    }
}

fn path_row(
    ui: &mut Ui,
    label: &str,
    hint: &str,
    value: &mut String,
    notice: &mut Option<&'static str>,
) {
    let label_id = ui.label(RichText::new(label).strong()).id;
    let browse_reserve = 60.0 + 2.0 * ui.spacing().button_padding.x + ui.spacing().item_spacing.x;
    if ui.available_width() >= browse_reserve + 140.0 {
        ui.horizontal(|ui| {
            let input_width = (ui.available_width() - browse_reserve).max(64.0);
            ui.add(
                TextEdit::singleline(value)
                    .hint_text(hint)
                    .desired_width(input_width),
            )
            .labelled_by(label_id);
            if ui.button("Browse").clicked() {
                choose_file(value, notice);
            }
        });
    } else {
        let width = ui.available_width().max(48.0);
        ui.add(
            TextEdit::singleline(value)
                .hint_text(hint)
                .desired_width(width),
        )
        .labelled_by(label_id);
        if ui.button("Browse").clicked() {
            choose_file(value, notice);
        }
    }
}

fn hint(ui: &mut Ui, message: &str) {
    ui.weak(message);
}

// Keep the checks and immutable Job construction separate from the click;
// there is no filesystem probe even when the form becomes ready.
fn action(
    ui: &mut Ui,
    label: &str,
    readiness: Result<(), &'static str>,
    prepare: impl FnOnce() -> Result<Job, &'static str>,
) -> Option<Job> {
    let clicked = ui
        .add_enabled(
            readiness.is_ok(),
            Button::new(RichText::new(label).strong()),
        )
        .clicked();
    if let Err(message) = readiness {
        hint(ui, message);
    }
    // PathBuf and input String allocation happens once on a successful click,
    // not in each repaint of an otherwise complete form.
    if clicked { prepare().ok() } else { None }
}

fn line_field(ui: &mut Ui, label: &str, placeholder: &str, value: &mut String) {
    let label_id = ui.label(RichText::new(label).strong()).id;
    let width = ui.available_width().max(48.0);
    ui.add(
        TextEdit::singleline(value)
            .hint_text(placeholder)
            .desired_width(width),
    )
    .labelled_by(label_id);
}

fn show_audit(ui: &mut Ui, forms: &mut Forms) -> Option<Job> {
    ui.label(RichText::new("Case & evidence").strong());
    line_field(ui, "Case ID", "e.g. CASE-01", &mut forms.case_id);
    hint(
        ui,
        "1–64 ASCII letters, digits, hyphens or underscores; start with a letter or digit.",
    );
    ui.add_space(6.0);
    path_row(
        ui,
        "HTTP headers",
        "Full header text or filtered header JSON",
        &mut forms.headers,
        &mut forms.picker_notice,
    );
    path_row(
        ui,
        "Browser inventory",
        "Optional aggregate JSON",
        &mut forms.browser,
        &mut forms.picker_notice,
    );
    path_row(
        ui,
        "Indicators",
        "Optional selected IOC lines",
        &mut forms.indicators,
        &mut forms.picker_notice,
    );
    path_row(
        ui,
        "Advisories",
        "Optional local inventory/advisory JSON",
        &mut forms.advisories,
        &mut forms.picker_notice,
    );
    ui.add_space(6.0);
    action(ui, "Run local audit", forms.audit_ready(), || {
        forms.audit_job()
    })
}

fn show_compare(ui: &mut Ui, forms: &mut Forms) -> Option<Job> {
    ui.label(RichText::new("Report snapshots").strong());
    path_row(
        ui,
        "Before",
        "AuditGlass report JSON",
        &mut forms.before,
        &mut forms.picker_notice,
    );
    path_row(
        ui,
        "After",
        "AuditGlass report JSON",
        &mut forms.after,
        &mut forms.picker_notice,
    );
    hint(
        ui,
        "Case IDs must match. Not observed is not evidence that a problem was fixed.",
    );
    ui.add_space(6.0);
    action(ui, "Compare reports", forms.compare_ready(), || {
        forms.compare_job()
    })
}

fn show_integrity(ui: &mut Ui, forms: &mut Forms) -> Option<Job> {
    ui.label(RichText::new("Local report").strong());
    path_row(
        ui,
        "Report",
        "AuditGlass report JSON",
        &mut forms.report,
        &mut forms.picker_notice,
    );
    line_field(
        ui,
        "Expected SHA-256",
        "64 hex characters; only needed for verification",
        &mut forms.expected,
    );
    hint(
        ui,
        "A checksum checks exact bytes, not report authenticity or the truth of observations.",
    );
    ui.add_space(6.0);
    let receipt = action(ui, "Create receipt", forms.receipt_ready(), || {
        forms.receipt_job()
    });
    ui.add_space(4.0);
    let verify = action(ui, "Verify checksum", forms.verify_ready(), || {
        forms.verify_job()
    });
    receipt.or(verify)
}

fn show_page(ui: &mut Ui, forms: &mut Forms, page: Page) -> Option<Job> {
    egui::Frame::group(ui.style())
        .show(ui, |ui| {
            let result = match page {
                Page::Audit => show_audit(ui, forms),
                Page::Compare => show_compare(ui, forms),
                Page::Integrity => show_integrity(ui, forms),
            };
            if let Some(message) = forms.picker_notice {
                ui.colored_label(ui.visuals().warn_fg_color, message);
                if ui.small_button("Dismiss").clicked() {
                    forms.picker_notice = None;
                }
            }
            result
        })
        .inner
}

pub fn show(ui: &mut Ui, forms: &mut Forms, page: Page, busy: bool) -> Option<Job> {
    // In-memory state only. Paths and case IDs are never persisted by this module.
    // Scope widget IDs by page so a focused edit does not transfer across pages.
    let result = ui
        .push_id(page.name(), |ui| {
            ui.add_enabled_ui(!busy, |ui| show_page(ui, forms, page))
                .inner
        })
        .inner;
    if busy {
        hint(ui, "Analysis is running. Wait for the worker result.");
        None
    } else {
        hint(
            ui,
            "Use only operator-selected, trusted local artifacts; do not include passwords, tokens or personal data.",
        );
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forms_start_empty_and_optional_paths_are_not_silently_modified() {
        let forms = Forms::default();
        assert!(forms.audit_job().is_err());
        assert!(forms.compare_job().is_err());
        assert!(forms.receipt_job().is_err());
        assert!(forms.verify_job().is_err());
        assert_eq!(optional_path(" "), Ok(None));
        assert_eq!(
            optional_path(" тест с пробелами.txt"),
            Ok(Some(PathBuf::from(" тест с пробелами.txt")))
        );
        assert!(optional_path("https://example.test/").is_err());
        assert!(optional_path(r"\\server\share\report.json").is_err());
        assert!(optional_path("bad\npath").is_err());
    }

    #[test]
    fn audit_job_copies_only_selected_paths_and_keeps_forms_separate() {
        let mut forms = Forms {
            before: "prior.json".into(),
            case_id: "DEMO".into(),
            headers: "fixtures/заголовки.txt".into(),
            ..Default::default()
        };
        let job = forms.audit_job().expect("syntactically valid input");
        match job {
            Job::Audit {
                case_id,
                headers,
                browser,
                indicators,
                advisories,
            } => {
                assert_eq!(case_id, "DEMO");
                assert_eq!(headers, Some(PathBuf::from("fixtures/заголовки.txt")));
                assert!(browser.is_none() && indicators.is_none() && advisories.is_none());
            }
            _ => panic!("unexpected job"),
        }
        assert_eq!(forms.before, "prior.json");
        forms.case_id = "bad/id".into();
        assert!(forms.audit_job().is_err());
    }

    #[test]
    fn ready_forms_never_submit_during_unattended_render() {
        let ctx = egui::Context::default();
        let mut forms = Forms {
            case_id: "DEMO".into(),
            headers: "fixtures/headers.txt".into(),
            before: "a.json".into(),
            after: "b.json".into(),
            report: "receipt.json".into(),
            expected: "ab".repeat(32),
            ..Default::default()
        };
        assert!(forms.audit_ready().is_ok());
        assert!(forms.compare_ready().is_ok());
        assert!(forms.verify_ready().is_ok());
        for width in [260.0, 680.0] {
            for page in Page::ALL {
                for busy in [false, true] {
                    ctx.run_ui(
                        egui::RawInput {
                            screen_rect: Some(egui::Rect::from_min_size(
                                egui::Pos2::ZERO,
                                egui::vec2(width, 850.0),
                            )),
                            ..Default::default()
                        },
                        |ui| assert!(show(ui, &mut forms, page, busy).is_none()),
                    )
                    .drop_without_applying_deltas();
                }
            }
        }
        assert_eq!(forms.headers, "fixtures/headers.txt");
        assert_eq!(forms.case_id, "DEMO");
    }

    #[test]
    fn exact_digest_is_required_only_for_verify() {
        let mut forms = Forms {
            report: "отчёт.json".into(),
            ..Default::default()
        };
        assert!(forms.receipt_job().is_ok());
        assert!(forms.verify_job().is_err());
        forms.expected = "AF".repeat(32);
        assert!(forms.verify_job().is_ok());
        forms.expected.push(' ');
        assert!(forms.verify_job().is_err());
        assert!(forms.receipt_job().is_ok());
    }
}
