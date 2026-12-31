//! Link the original icon into the Windows MSVC GUI executable, without an
//! external resource compiler or new Cargo dependency. Other binaries and
//! platforms are unchanged.
use std::{env, fs, path::PathBuf};

const ICO: &[u8] = include_bytes!("assets/auditglass.ico");

fn u16_at(data: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes(data[offset..offset + 2].try_into().expect("ICO u16"))
}

fn u32_at(data: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(data[offset..offset + 4].try_into().expect("ICO u32"))
}

fn resource(out: &mut Vec<u8>, kind: u16, name: u16, data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(&32u32.to_le_bytes());
    for ordinal in [kind, name] {
        out.extend_from_slice(&0xffffu16.to_le_bytes());
        out.extend_from_slice(&ordinal.to_le_bytes());
    }
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&(if kind == 0 { 0u16 } else { 0x0030 }).to_le_bytes());
    out.extend_from_slice(&(if kind == 0 { 0u16 } else { 0x0409 }).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(data);
    out.resize(out.len().next_multiple_of(4), 0);
}

fn main() {
    println!("cargo::rerun-if-changed=assets/auditglass.ico");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows")
        || env::var("CARGO_CFG_TARGET_ENV").as_deref() != Ok("msvc")
    {
        return;
    }
    assert_eq!(u16_at(ICO, 0), 0);
    assert_eq!(u16_at(ICO, 2), 1);
    let count = u16_at(ICO, 4);
    assert_eq!(count, 7);
    let mut res = Vec::new();
    let mut group = ICO[..6].to_vec();
    resource(&mut res, 0, 0, &[]);
    for i in 0..count {
        let entry = 6 + usize::from(i) * 16;
        let len = u32_at(ICO, entry + 8) as usize;
        let offset = u32_at(ICO, entry + 12) as usize;
        let id = i + 1;
        let data = &ICO[offset..offset + len];
        resource(&mut res, 3, id, data);
        group.extend_from_slice(&ICO[entry..entry + 12]);
        group.extend_from_slice(&id.to_le_bytes());
    }
    resource(&mut res, 14, 1, &group);
    let path = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo OUT_DIR")).join("auditglass.res");
    fs::write(&path, res).expect("write GUI icon resource");
    println!(
        "cargo::rustc-link-arg-bin=auditglass-desktop={}",
        path.display()
    );
}
