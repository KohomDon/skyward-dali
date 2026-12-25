//! Device-specific bring-up for dali (REDMI K80 Ultra, MT6991), ported from
//! the validated 0.3.1 private fork (localhosts-A/skyward).
//!
//! The installed system keeps its AP touchscreen drivers in vendor_dlkm.
//! Those kernel modules contain a probe function that fails when started from
//! the recovery environment; the 0.3.1 fork patches 16 bytes of that function's
//! prologue into an early `return 0` / `return 1` before loading them, checking
//! the whole-file SHA256 before and after. Loading an unpatched `.ko` makes the
//! kernel panic (this was the automatic reboot seen in r2).
//!
//! All constants below (offsets, 16-byte machine code, preimage/result hashes)
//! were recovered from the working 0.3.1 recovery binary. A pattern fallback
//! keeps the patch working when the installed system's `.ko` differs slightly
//! from the one 0.3.1 was built against.

use anyhow::Result;
use std::fs;
use std::io::Write;
use std::os::unix::io::{AsRawFd, FromRawFd};
use std::path::{Path, PathBuf};

/// Where the installed system keeps its own kernel modules.
const DLKM: &str = "/vendor_dlkm/lib/modules";

/// Enable raw touch reporting for the recovery's own touch handling.
const ENABLE_TOUCH_RAW: &str = "/sys/class/touch/touch_dev/enable_touch_raw";

/// The vibration motor driver on dali.
const HAPTIC_MODULE: &str = "cs40l26-i2c";

/// Touch controller that needs no binary patch.
const FOCALTECH_MODULE: &str = "focaltech_touch_dali";

fn note(msg: &str) {
    let _ = skyward_sys::kmsg(msg);
}

/// One module's binary patch: replace 16 bytes at `offset` with `result`.
struct Patch {
    name: &'static str,
    preimage_sha: &'static str,
    result_sha: &'static str,
    offset: usize,
    preimage: [u8; 16],
    result: [u8; 16],
}

const fn hex_nibble(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        b'A'..=b'F' => c - b'A' + 10,
        _ => 0,
    }
}

const fn hex16(s: &str) -> [u8; 16] {
    let b = s.as_bytes();
    let mut out = [0u8; 16];
    let mut i = 0;
    while i < 16 {
        out[i] = (hex_nibble(b[2 * i]) << 4) | hex_nibble(b[2 * i + 1]);
        i += 1;
    }
    out
}

/// The 0.3.1 private fork's AP touch patch table, in load order.
///
/// `scp.ko`: `paciasp; stp x29,x30,[sp,#-48]!; stp x19,x20,[sp,#16]; stp x21,x22,[sp,#32]`
///           -> `paciasp; mov w0,#0; autiasp; ret`
/// `goodix_core_dali.ko`: `paciasp; stp x29,x30,[sp,#-32]!; stp x20,x21,[sp,#16]; mov x29,sp`
///           -> `paciasp; mov w0,#1; autiasp; ret`
const PATCHES: [Patch; 2] = [
    Patch {
        name: "scp.ko",
        preimage_sha: "bff753c2dcd09c00464c964831fd8fb10b16f47d3a9b364828b4e85b1fd90eac",
        result_sha: "d7596bdc79f9c2db3f1fd09b7ab4bd5a0d770e6ecfe96f79a5f96ec46005305b",
        offset: 0x20884,
        preimage: hex16("3f2303d5fd7bbda9f65701a9f44f02a9"),
        result: hex16("3f2303d500008052bf2303d5c0035fd6"),
    },
    Patch {
        name: "goodix_core_dali.ko",
        preimage_sha: "73eee232e950c0144392163b1d235c5df474a239c61d31124e639ba4243310a7",
        result_sha: "1306a65870006e8691d4d4ed6aa4b858b03558cffc326987fd0b149e1c64b377",
        offset: 0x2a854,
        preimage: hex16("3f2303d5fd7bbea9f44f01a9fd030091"),
        result: hex16("3f2303d520008052bf2303d5c0035fd6"),
    },
];

/// Minimal self-contained SHA-256 (FIPS 180-4), used to verify the patched
/// module binaries without pulling in another crate.
fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = data.to_vec();
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[4 * i],
                chunk[4 * i + 1],
                chunk[4 * i + 2],
                chunk[4 * i + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    let mut out = [0u8; 32];
    for i in 0..8 {
        out[4 * i..4 * i + 4].copy_from_slice(&h[i].to_be_bytes());
    }
    out
}

fn to_hex(data: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(data.len() * 2);
    for b in data {
        s.push(DIGITS[(b >> 4) as usize] as char);
        s.push(DIGITS[(b & 0xf) as usize] as char);
    }
    s
}

/// Find every occurrence of `needle` in `haystack`.
fn find_all(haystack: &[u8], needle: &[u8]) -> Vec<usize> {
    let mut out = Vec::new();
    if needle.is_empty() || needle.len() > haystack.len() {
        return out;
    }
    for i in 0..=haystack.len() - needle.len() {
        if &haystack[i..i + needle.len()] == needle {
            out.push(i);
        }
    }
    out
}

/// Load a kernel module directly from memory via `memfd_create` + `finit_module`.
/// This avoids needing a writable filesystem for the patched `.ko`.
fn insmod_bytes(data: &[u8]) -> Result<()> {
    let name = std::ffi::CString::new("dali-ko").unwrap();
    let fd = unsafe { libc::syscall(libc::SYS_memfd_create, name.as_ptr(), 1 as libc::c_uint) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: `fd` is a fresh memfd owned by this call.
    let mut file = unsafe { std::fs::File::from_raw_fd(fd as i32) };
    let result = (|| -> std::io::Result<()> {
        file.write_all(data)?;
        let params = std::ffi::CString::new("").unwrap();
        let rc = unsafe {
            libc::syscall(
                libc::SYS_finit_module,
                file.as_raw_fd(),
                params.as_ptr(),
                0 as libc::c_int,
            )
        };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    })();
    match result {
        Ok(()) => Ok(()),
        // EEXIST means the module is already in the kernel.
        Err(e) if e.raw_os_error() == Some(libc::EEXIST) => Ok(()),
        Err(e) => Err(e.into()),
    }
}

/// Find the kernel module for `stem`, either by its exact name or as a
/// versioned file that starts with it.
fn find_module(dir: &Path, stem: &str) -> Option<PathBuf> {
    let exact = dir.join(format!("{stem}.ko"));
    if exact.is_file() {
        return Some(exact);
    }
    fs::read_dir(dir).ok()?.flatten().map(|e| e.path()).find(|p| {
        p.file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with(stem) && n.ends_with(".ko"))
    })
}

/// Load `stem` and its dependencies, in the order `modules.dep` gives.
fn load_one(dir: &Path, stem: &str) -> Result<Vec<PathBuf>> {
    let graph = skyward_modules::parse_dep(dir)?;
    let file = format!("{stem}.ko");
    let mut loaded = Vec::new();
    for m in graph.load_order(std::slice::from_ref(&file)) {
        let name = m.trim_end_matches(".ko");
        let path = graph.resolve_path(&m).or_else(|| find_module(dir, name));
        if let Some(path) = path
            && path.is_file()
        {
            skyward_modules::insmod(&path, "")?;
            loaded.push(path);
        }
    }
    Ok(loaded)
}

/// Load the unpatched dependencies of `name`, then apply and load its patch.
fn load_patched(dir: &Path, p: &Patch) -> Result<()> {
    let file = format!("{}.ko", p.name.trim_end_matches(".ko"));
    if let Ok(graph) = skyward_modules::parse_dep(dir) {
        for m in graph.load_order(std::slice::from_ref(&file)) {
            if m == file {
                continue;
            }
            let stem = m.trim_end_matches(".ko");
            if let Some(path) = graph.resolve_path(&m).or_else(|| find_module(dir, stem))
                && path.is_file()
            {
                let _ = skyward_modules::insmod(&path, "");
            }
        }
    }
    let path = dir.join(p.name);
    let mut data = fs::read(&path)?;
    let before = to_hex(&sha256(&data));
    if before != p.preimage_sha {
        note(&format!(
            "dali: {} preimage hash differs (expected {}, got {})",
            p.name, p.preimage_sha, before
        ));
    }
    // Prefer the exact offset from the 0.3.1 fork; fall back to the nearest
    // occurrence of the 16-byte prologue if the module layout shifted.
    let at = if data.get(p.offset..p.offset + 16) == Some(&p.preimage[..]) {
        Some(p.offset)
    } else {
        find_all(&data, &p.preimage)
            .into_iter()
            .min_by_key(|i| (*i as isize - p.offset as isize).abs())
    };
    let Some(at) = at else {
        note(&format!("dali: {} patch preimage not found", p.name));
        return Ok(());
    };
    if at != p.offset {
        note(&format!(
            "dali: {} patch applied at 0x{:x} instead of 0x{:x}",
            p.name, at, p.offset
        ));
    }
    data[at..at + 16].copy_from_slice(&p.result);
    let after = to_hex(&sha256(&data));
    if after != p.result_sha {
        note(&format!(
            "dali: {} result hash differs (expected {}, got {})",
            p.name, p.result_sha, after
        ));
    }
    insmod_bytes(&data)?;
    note(&format!("dali: patched and loaded {}", p.name));
    Ok(())
}

/// Bring up dali's AP touchscreen and vibration motor.
pub fn bring_up() {
    let dir = Path::new(DLKM);
    if !dir.is_dir() {
        note("dali: /vendor_dlkm/lib/modules is not mounted; AP touch modules not loaded");
        return;
    }
    note("dali: stage Dali AP touch modules");
    for p in &PATCHES {
        match load_patched(dir, p) {
            Ok(()) => {}
            Err(e) => note(&format!("dali: {} failed: {e:#}", p.name)),
        }
    }
    match load_one(dir, FOCALTECH_MODULE) {
        Ok(paths) if !paths.is_empty() => {
            note(&format!("dali: loaded {FOCALTECH_MODULE} ({} files)", paths.len()));
        }
        Ok(_) => note(&format!("dali: {FOCALTECH_MODULE} not found")),
        Err(e) => note(&format!("dali: {FOCALTECH_MODULE} failed: {e:#}")),
    }
    // The 0.3.1 fork waits for the touch panel's firmware/registered device
    // to settle before selecting coordinates; writing immediately after the
    // module returns can be too early for the panel to accept it.
    std::thread::sleep(std::time::Duration::from_millis(100));
    // The firmware keeps the mode it was left in by the system. Coming from a
    // locked, dark screen it stays in gesture mode and answers every touch
    // with gesture packets ("unknown touch event"), never finger coordinates.
    // Close every gesture switch touch_dev offers, then re-select coordinates.
    let touch_dev = Path::new("/sys/class/touch/touch_dev");
    if touch_dev.is_dir() {
        if let Ok(entries) = fs::read_dir(touch_dev) {
            let names: Vec<String> = entries
                .filter_map(|e| e.ok())
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect();
            note(&format!("dali: touch_dev nodes: {}", names.join(",")));
        }
        for switch in ["gesture_mode", "fts_gesture_mode", "enable_gesture"] {
            let path = touch_dev.join(switch);
            if path.is_file() {
                match fs::write(&path, "0") {
                    Ok(()) => note(&format!("dali: {switch} set to 0")),
                    Err(e) => note(&format!("dali: cannot write {switch}: {e:#}")),
                }
            }
        }
    }
    if Path::new(ENABLE_TOUCH_RAW).is_file() {
        match fs::write(ENABLE_TOUCH_RAW, "0") {
            Ok(()) => note("dali: select Dali touch coordinates"),
            Err(e) => note(&format!("dali: cannot enable raw touch: {e:#}")),
        }
        // Report what the panel answered with, so a later log shows the mode
        // it settled in.
        if let Ok(state) = fs::read_to_string(ENABLE_TOUCH_RAW) {
            note(&format!("dali: enable_touch_raw reads {}", state.trim()));
        }
    }
    // The driver's own gesture switch is not under touch_dev but on the
    // device it is bound to, and switching it only changes what the driver
    // reads, not what the firmware sends. The firmware itself takes its
    // gesture switch off through the debug channel's register write, which
    // is what its resume does: one for write register, then the register,
    // then the value.
    //
    // The firmware forgets the switch whenever the panel resets — and the
    // display's change from 60 to 120 Hz as the pages first come up resets
    // it. So the write is not once but on a quiet timer, and the timer's
    // work is what keeps the panel in coordinate mode for good.
    if Path::new("/proc/ftxxxx-debug").is_file() {
        apply_touch_firmware_mode(true);
        std::thread::spawn(|| loop {
            // One second: a panel reset inside the wait leaves the touch
            // dead until the write comes round again, and five was too
            // long to wait through.
            std::thread::sleep(std::time::Duration::from_secs(1));
            apply_touch_firmware_mode(false);
        });
    } else {
        note("dali: /proc/ftxxxx-debug is not there");
    }
    for devices in [Path::new("/sys/bus/spi/devices"), Path::new("/sys/class/touch/touch_dev")] {
        if let Ok(entries) = fs::read_dir(devices) {
            for entry in entries.filter_map(|e| e.ok()) {
                let switch = entry.path().join("fts_gesture_mode");
                if switch.is_file() {
                    match fs::write(&switch, "0").and_then(|()| fs::read_to_string(&switch)) {
                        Ok(state) => note(&format!("dali: {} set to {}", switch.display(), state.trim())),
                        Err(e) => note(&format!("dali: cannot write {}: {e:#}", switch.display())),
                    }
                }
            }
        }
    }
    // The motor's driver sends its DSP to sleep after it is idle, and the
    // first click after that wake has failed or hung; while the pages run,
    // keep it awake, so a click meets no waking at all.
    let motor = Path::new("/sys/bus/i2c/devices/1-0043");
    for timeout in ["pm_stdby_timeout_ms", "pm_active_timeout_ms"] {
        let path = motor.join(timeout);
        if path.is_file() {
            match fs::read_to_string(&path).and_then(|old| {
                fs::write(&path, "600000")?;
                let new = fs::read_to_string(&path)?;
                Ok((old, new))
            }) {
                Ok((old, new)) => note(&format!("dali: motor {} was {} now {}", timeout, old.trim(), new.trim())),
                Err(e) => note(&format!("dali: cannot hold the motor awake with {timeout}: {e:#}")),
            }
        }
    }
    if let Ok(state) = fs::read_to_string(motor.join("dsp_state")) {
        note(&format!("dali: motor dsp_state {}", state.trim()));
    }
    note("dali: Dali AP touch modules loaded");
    match load_one(dir, HAPTIC_MODULE) {
        Ok(paths) if !paths.is_empty() => {
            note(&format!("dali: loaded {HAPTIC_MODULE} ({} files)", paths.len()));
        }
        Ok(_) => note(&format!("dali: {HAPTIC_MODULE} not found")),
        Err(e) => note(&format!("dali: Dali vibration driver not loaded: {e:#}")),
    }
}

/// Put the touch panel's firmware back into coordinate mode: the gesture
/// register closed, the driver's own gesture switch off, and the coordinate
/// selection made again. Said aloud only the first time, and then only once
/// a minute, so the timer leaves no flood in the log.
fn apply_touch_firmware_mode(first: bool) {
    let said = if first {
        true
    } else {
        static SAID: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        SAID.fetch_add(1, std::sync::atomic::Ordering::Relaxed) % 12 == 0
    };
    match fs::write("/proc/ftxxxx-debug", [0x01u8, 0xD0, 0x00]) {
        Ok(()) if said => note("dali: firmware gesture register 0xD0 written 0"),
        Ok(()) => {}
        Err(e) if said => note(&format!("dali: cannot write the firmware gesture register: {e:#}")),
        Err(_) => {}
    }
    if Path::new(ENABLE_TOUCH_RAW).is_file() {
        if let Err(e) = fs::write(ENABLE_TOUCH_RAW, "0") {
            if said {
                note(&format!("dali: cannot re-select raw touch: {e:#}"));
            }
        }
    }
    for entry in std::fs::read_dir("/sys/bus/spi/devices").into_iter().flatten().flatten() {
        let switch = entry.path().join("fts_gesture_mode");
        if switch.is_file() {
            let _ = fs::write(&switch, "0");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_known_vector() {
        assert_eq!(
            to_hex(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            to_hex(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn patch_constants() {
        assert_eq!(PATCHES[0].preimage.len(), 16);
        assert_eq!(PATCHES[1].result.len(), 16);
        assert_eq!(PATCHES[0].preimage_sha.len(), 64);
    }
}
