use std::io::Write;

fn arr(bytes: &[u8]) -> String {
    format!("&[{}]", bytes.iter().map(|b| b.to_string()).collect::<Vec<_>>().join(","))
}

fn main() {
    for k in ["LSRV_FILES","LSRV_DIRS","LSRV_ARGV","LSRV_PROG","LSRV_STDIN","LSRV_GUEST_ELF","LSRV_CMD"] {
        println!("cargo:rerun-if-env-changed={}", k);
    }
    // LSRV_* variables point at files; re-run when their contents change too.
    for k in ["LSRV_ARGV","LSRV_STDIN","LSRV_CMD"] {
        if let Ok(p) = std::env::var(k) { println!("cargo:rerun-if-changed={}", p); }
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
    // Optional argv override (NUL-separated), e.g. for container command tests.
    let cmd = std::env::var("LSRV_CMD").ok().and_then(|p| std::fs::read(p).ok()).unwrap_or_default();
    writeln!(f, "pub static INIT_CMD: &[u8] = {};", arr(&cmd)).unwrap();
    let prog = std::env::var("LSRV_PROG").unwrap_or_else(|_| "/bin/guest".into());
    writeln!(f, "pub static INIT_PROG: &[u8] = {};", arr(prog.as_bytes())).unwrap();
    let stdin = std::env::var("LSRV_STDIN").ok().and_then(|p| std::fs::read(p).ok()).unwrap_or_default();
    writeln!(f, "pub static INIT_STDIN: &[u8] = {};", arr(&stdin)).unwrap();
    // Optional embedded static guest ELF (when not in the rootfs table).
    let guest = std::env::var("LSRV_GUEST_ELF").ok().and_then(|p| std::fs::read(p).ok()).unwrap_or_default();
    writeln!(f, "pub static INIT_GUEST_ELF: &[u8] = {};", arr(&guest)).unwrap();

    // Guest-side payload ELFs, embedded as prebuilt blobs (no gcc at build time;
    // the server itself stays pure Rust). vdso/vdso.c and fastlib/fastlib.c are
    // the reference sources; rebuild with tools/build_payloads.sh.
    println!("cargo:rerun-if-changed=vdso/vdso.bin");
    println!("cargo:rerun-if-changed=fastlib/fastlib.so");
    let vdso = std::fs::read("vdso/vdso.bin").unwrap_or_default();
    writeln!(f, "pub static VDSO_ELF: &[u8] = {};", arr(&vdso)).unwrap();
    let fastlib = std::fs::read("fastlib/fastlib.so").unwrap_or_default();
    writeln!(f, "pub static FASTLIB_ELF: &[u8] = {};", arr(&fastlib)).unwrap();
}
