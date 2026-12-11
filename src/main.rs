#![forbid(unsafe_code)]
use sigmaos_kill::{send_signal, signal_number};
use std::env;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.iter().any(|a| a == "--help") {
        println!("Usage: kill [-s SIGNAL | -SIGNAL] PID...\n       kill -l [SIGNAL]...\n\nSend signals to processes.\n\n  -s, --signal=SIGNAL   specify the name or number of the signal to be sent\n  -l, --list            list signal names, or convert signal names to/from numbers\n      --help        display this help and exit\n      --version     output version information and exit");
        return ExitCode::SUCCESS;
    }
    if args.iter().any(|a| a == "--version") {
        println!("kill (SigmaOS) 0.1.0");
        return ExitCode::SUCCESS;
    }
    if args.is_empty() {
        eprintln!("kill: usage: kill [-s sigspec | -n signum | -sigspec] pid | jobspec ... or kill -l [sigspec]");
        return ExitCode::from(1);
    }
    // kill -l: list signals
    if args[0] == "-l" || args[0] == "--list" {
        if args.len() > 1 {
            for a in &args[1..] {
                if let Ok(n) = a.parse::<i32>() {
                    if let Some(name) = signal_name(n) {
                        println!("{name}");
                    }
                } else if let Some(n) = signal_number(a) {
                    println!("{n}");
                }
            }
        } else {
            // GNU layout: " NN) SIGNAME" tab-separated, five per line.
            let mut entries: Vec<String> = Vec::new();
            for n in 1..=31 {
                if let Some(name) = signal_name(n) {
                    entries.push(format!("{n:2}) SIG{name}"));
                }
            }
            for n in 34..=64 {
                let name = if n == 34 {
                    "RTMIN".to_string()
                } else if n <= 49 {
                    format!("RTMIN+{}", n - 34)
                } else if n == 64 {
                    "RTMAX".to_string()
                } else {
                    format!("RTMAX-{}", 64 - n)
                };
                entries.push(format!("{n:2}) SIG{name}"));
            }
            for (i, e) in entries.iter().enumerate() {
                if i > 0 {
                    if i % 5 == 0 {
                        println!();
                    } else {
                        print!("\t");
                    }
                }
                print!("{e}");
            }
            println!();
        }
        return ExitCode::SUCCESS;
    }
    let mut sig = 15i32; // default TERM
    let mut pids: Vec<i32> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == "-s" || a == "--signal" {
            i += 1;
            if i < args.len() {
                sig = signal_number(&args[i]).unwrap_or(15);
            }
        } else if let Some(rest) = a.strip_prefix("-s") {
            if !rest.is_empty() {
                sig = signal_number(rest).unwrap_or(15);
            }
        } else if let Some(rest) = a.strip_prefix('-') {
            if !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()) {
                sig = rest.parse().unwrap_or(15);
            } else if !rest.is_empty() {
                sig = signal_number(rest).unwrap_or(15);
            }
        } else if let Ok(p) = a.parse::<i32>() {
            pids.push(p);
        } else {
            eprintln!("kill: {a}: arguments must be process or job IDs");
            return ExitCode::from(1);
        }
        i += 1;
    }
    if pids.is_empty() {
        eprintln!("kill: usage: kill [-s sigspec | -n signum | -sigspec] pid | jobspec ... or kill -l [sigspec]");
        return ExitCode::from(1);
    }
    let mut status = ExitCode::SUCCESS;
    for p in pids {
        match send_signal(p, sig) {
            Ok(_) => {}
            Err(e) => {
                eprintln!("kill: ({p}): {e}");
                status = ExitCode::from(1);
            }
        }
    }
    status
}

fn signal_name(n: i32) -> Option<&'static str> {
    Some(match n {
        1 => "HUP",
        2 => "INT",
        3 => "QUIT",
        4 => "ILL",
        5 => "TRAP",
        6 => "ABRT",
        7 => "BUS",
        8 => "FPE",
        9 => "KILL",
        10 => "USR1",
        11 => "SEGV",
        12 => "USR2",
        13 => "PIPE",
        14 => "ALRM",
        15 => "TERM",
        16 => "STKFLT",
        17 => "CHLD",
        18 => "CONT",
        19 => "STOP",
        20 => "TSTP",
        21 => "TTIN",
        22 => "TTOU",
        23 => "URG",
        24 => "XCPU",
        25 => "XFSZ",
        26 => "VTALRM",
        27 => "PROF",
        28 => "WINCH",
        29 => "IO",
        30 => "PWR",
        31 => "SYS",
        _ => return None,
    })
}
