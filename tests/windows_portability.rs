use std::fs;
use std::process::Command;

#[test]
fn utf8_bom_crlf_unicode_path_and_direct_output_match_plain_lf() {
    let dir = std::env::temp_dir().join(format!("auditglass тест {}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let plain = dir.join("normal headers.txt");
    let bom = dir.join("заголовки с BOM.txt");
    let out = dir.join("результат отчёта.json");
    let fixture =
        "HTTP/1.1 200 OK\nContent-Type: text/html\nSet-Cookie: demo=synthetic-secret-canary\n\n";
    fs::write(&plain, fixture).unwrap();
    fs::write(&bom, format!("\u{feff}{}", fixture.replace('\n', "\r\n"))).unwrap();
    let build = |input: &std::path::Path| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_auditglass"));
        cmd.args(["audit", "--case", "PORTABLE", "--headers"])
            .arg(input);
        cmd
    };
    let a = build(&plain).output().unwrap();
    assert!(a.status.success(), "plain input rejected");
    let b = build(&bom).arg("--output").arg(&out).output().unwrap();
    assert!(b.status.success(), "BOM input rejected");
    assert!(b.stdout.is_empty());
    assert_eq!(a.stdout, fs::read(&out).unwrap());
    assert!(
        !String::from_utf8(a.stdout.clone())
            .unwrap()
            .contains("synthetic-secret-canary")
    );
    let c = build(&bom).arg("--output").arg(&out).output().unwrap();
    assert!(!c.status.success(), "existing report overwritten");
    assert_eq!(a.stdout, fs::read(&out).unwrap());
    fs::remove_dir_all(dir).unwrap();
}
