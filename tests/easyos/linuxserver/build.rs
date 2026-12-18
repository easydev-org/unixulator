use std::io::Write;

fn arr(bytes: &[u8]) -> String {
    format!("&[{}]", bytes.iter().map(|b| b.to_string()).collect::<Vec<_>>().join(","))
}

fn main() {
    for k in ["LSRV_FILES","LSRV_DIRS","LSRV_ARGV","LSRV_PROG","LSRV_STDIN","LSRV_GUEST_ELF"] {
        println!("cargo:rerun-if-env-changed={}", k);
    }
    println!("cargo:rerun-if-changed=build.rs");
    let out = std::env::var("OUT_DIR").unwrap();
    let mut f = std::fs::File::create(format!("{}/lsrv_embed.rs", out)).unwrap();

    // Rootfs: guest-path=host-path;...
    let mut files: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    if let Ok(spec) = std::env::var("LSRV_FILES") {
        for item in spec.split(';') {
            if item.is_empty() { continue; }
            if let Some((gp, hp)) = item.split_once('=') {
                if let Ok(d) = std::fs::read(hp) {
                    files.push((gp.as_bytes().to_vec(), d));
                }
            }
        }
    }
    let mut dirs: Vec<Vec<u8>> = Vec::new();
    if let Ok(spec) = std::env::var("LSRV_DIRS") {
        for d in spec.split(';') {
            if !d.is_empty() { dirs.push(d.as_bytes().to_vec()); }
        }
    }
    writeln!(f, "pub static ROOTFS_FILES: &[(&[u8], &[u8])] = &[{}];",
        files.iter().map(|(p, d)| format!("({}, {})", arr(p), arr(d))).collect::<Vec<_>>().join(", ")).unwrap();
    writeln!(f, "pub static ROOTFS_DIRS: &[&[u8]] = &[{}];",
        dirs.iter().map(|d| arr(d)).collect::<Vec<_>>().join(", ")).unwrap();

    // Initial argv (NUL-separated).
    let argv = std::env::var("LSRV_ARGV").ok().and_then(|p| std::fs::read(p).ok()).unwrap_or_default();
    writeln!(f, "pub static INIT_ARGV: &[u8] = {};", arr(&argv)).unwrap();
    let prog = std::env::var("LSRV_PROG").unwrap_or_else(|_| "/bin/guest".into());
    writeln!(f, "pub static INIT_PROG: &[u8] = {};", arr(prog.as_bytes())).unwrap();
    let stdin = std::env::var("LSRV_STDIN").ok().and_then(|p| std::fs::read(p).ok()).unwrap_or_default();
    writeln!(f, "pub static INIT_STDIN: &[u8] = {};", arr(&stdin)).unwrap();
    // Optional embedded static guest ELF (when not in the rootfs table).
    let guest = std::env::var("LSRV_GUEST_ELF").ok().and_then(|p| std::fs::read(p).ok()).unwrap_or_default();
    writeln!(f, "pub static INIT_GUEST_ELF: &[u8] = {};", arr(&guest)).unwrap();

    // vDSO image: compile vdso/vdso.c (or use the committed prebuilt blob).
    println!("cargo:rerun-if-changed=vdso/vdso.c");
    println!("cargo:rerun-if-changed=vdso/vdso.map");
    let vdso = {
        let out_vdso = format!("{}/vdso.so", out);
        let ok = std::process::Command::new("gcc")
            .args(["-O2", "-fPIC", "-fno-stack-protector", "-fno-asynchronous-unwind-tables",
                   "-nostdlib", "-shared", "-Wl,-soname,linux-vdso.so.1", "-Wl,--hash-style=both",
                   "-Wl,--version-script=vdso/vdso.map", "-Wl,-z,now", "-o", &out_vdso,
                   "vdso/vdso.c"])
            .status().map(|s| s.success()).unwrap_or(false);
        if ok {
            std::fs::read(&out_vdso).unwrap_or_default()
        } else {
            std::fs::read("vdso/vdso.bin").unwrap_or_default()
        }
    };
    writeln!(f, "pub static VDSO_ELF: &[u8] = {};", arr(&vdso)).unwrap();
}
