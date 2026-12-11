//! kill — send a signal to processes.
#![forbid(unsafe_code)]

use rustix::process::{kill_process, Pid, Signal};
use std::io;

/// Signal number by name (common subset + numbers).
pub fn signal_number(name: &str) -> Option<i32> {
    let up = name.trim_start_matches("SIG").to_uppercase();
    Some(match up.as_str() {
        "HUP" => 1,
        "INT" => 2,
        "QUIT" => 3,
        "ILL" => 4,
        "TRAP" => 5,
        "ABRT" => 6,
        "BUS" => 7,
        "FPE" => 8,
        "KILL" => 9,
        "USR1" => 10,
        "SEGV" => 11,
        "USR2" => 12,
        "PIPE" => 13,
        "ALRM" => 14,
        "TERM" => 15,
        "STKFLT" => 16,
        "CHLD" => 17,
        "CONT" => 18,
        "STOP" => 19,
        "TSTP" => 20,
        "TTIN" => 21,
        "TTOU" => 22,
        "URG" => 23,
        "XCPU" => 24,
        "XFSZ" => 25,
        "VTALRM" => 26,
        "PROF" => 27,
        "WINCH" => 28,
        "IO" => 29,
        "PWR" => 30,
        "SYS" => 31,
        "0" => 0,
        "1" => 1,
        "2" => 2,
        "9" => 9,
        "15" => 15,
        _ => {
            if let Ok(n) = name.parse::<i32>() {
                return Some(n);
            }
            return None;
        }
    })
}

/// Send signal `sig` to pid.
pub fn send_signal(pid: i32, sig: i32) -> io::Result<()> {
    let s = Signal::from_named_raw(sig)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "bad signal"))?;
    let p = Pid::from_raw(pid)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "bad pid"))?;
    kill_process(p, s).map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))
}
