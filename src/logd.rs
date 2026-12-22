// logd.rs — synthesized Android logd sockets (included from main.rs).
//
// Android processes talk to logd through three AF_UNIX pathname sockets under
// /dev/socket:
//   logd  (SOCK_STREAM)    control protocol: "getLogSize <id>",
//                          "getLogSizeReadable <id>", "getLogSizeUsed <id>",
//                          "clear <id>", "getPruneList", "setPruneList ..."
//                          replies with a NUL-terminated string ("success" or a
//                          decimal integer).
//   logdr (SOCK_SEQPACKET) log reader: "stream lids=..." / "dumpAndClose ...";
//                          we synthesize an empty log (immediate EOF).
//   logdw (SOCK_DGRAM)     log writer: payloads are accepted and discarded.
//
// No daemon is needed: the listeners are created at startup and each accepted
// connection gets a `synth` tag on its UnixSock so writes are answered in the
// kernel ABI layer.

const SYNTH_LOGD: u8 = 1;
const SYNTH_LOGR: u8 = 2;
const SYNTH_LOGDW: u8 = 3;
const SYNTH_KMSGD: u8 = 4;

fn logd_default_size(log_id: u32) -> u32 {
    match log_id {
        0 => 4 * 1024 * 1024, // main
        1 => 1024 * 1024,     // system
        2 => 1024 * 1024,     // radio
        3 => 1024 * 1024,     // events
        4 => 1024 * 1024,     // crash
        5 => 1024 * 1024,     // stats
        6 => 1024 * 1024,     // security
        7 => 256 * 1024,      // kernel
        _ => 256 * 1024,
    }
}

fn logd_uint_reply(mut v: u32) -> Vec<u8> {
    let mut b = [0u8; 12];
    let mut i = 12usize;
    if v == 0 { i -= 1; b[i] = b'0'; }
    while v > 0 { i -= 1; b[i] = b'0' + (v % 10) as u8; v /= 10; }
    let mut out = b[i..].to_vec();
    out.push(0);
    out
}

/// Parse "cmd arg" (first token + optional u32) and produce the logd reply.
fn logd_control_reply(cmd: &[u8]) -> Vec<u8> {
    let s = core::str::from_utf8(cmd).unwrap_or("");
    let mut it = s.split(|c: char| c == ' ' || c == '\0').filter(|x| !x.is_empty());
    let word = it.next().unwrap_or("");
    let arg = it.next().and_then(|x| x.parse::<u32>().ok());
    match word {
        "getLogSize" | "getLogSizeReadable" => logd_uint_reply(logd_default_size(arg.unwrap_or(3))),
        "getLogSizeUsed" => logd_uint_reply(0),
        _ => b"success\0".to_vec(),
    }
}

/// Create the synthetic logd listeners and their /dev/socket nodes.
pub fn logd_init() {
    let v = vfs();
    for d in [b"/dev".as_slice(), b"/dev/socket"] {
        if v.resolve(d, false).is_err() { v.create_upper(d, KIND_DIR, Vec::new(), 0o040755); }
    }
    for (path, synth) in [
        (b"/dev/socket/logd".as_slice(), SYNTH_LOGD),
        (b"/dev/socket/logdr".as_slice(), SYNTH_LOGR),
        (b"/dev/socket/logdw".as_slice(), SYNTH_LOGDW),
        (b"/dev/socket/kmsgd".as_slice(), SYNTH_KMSGD),
        (b"/dev/socket/property_service".as_slice(), 5),
        (b"/dev/socket/property_service_for_system".as_slice(), 5),
    ] {
        if unix_find_listener(path).is_some() { continue; }
        let sid = unix_new(0);
        let us = unix_socks();
        if let Some(Some(u)) = us.get_mut(sid) {
            u.path = path.to_vec();
            u.listening = true;
            u.synth = synth;
            u.kind = 0;
        }
        vfs().create_upper(path, KIND_FILE, Vec::new(), 0o140777);
    }
}
