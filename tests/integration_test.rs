use pretty_assertions::assert_eq;
use std::os::unix::process::CommandExt;
use std::process::Command;

fn kill(args: &[&str]) -> (i32, Vec<u8>, Vec<u8>) {
    let out = Command::new(env!("CARGO_BIN_EXE_kill"))
        .arg0("kill")
        .args(args)
        .output()
        .expect("spawn kill");
    (out.status.code().unwrap_or(-1), out.stdout, out.stderr)
}

fn txt(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

#[test]
fn list_all_signals() {
    let (rc, out, err) = kill(&["-l"]);
    assert_eq!(rc, 0);
    assert_eq!(err, b"");
    let s = txt(&out);
    // GNU layout: 4 per line? actually one per line? check format
    assert!(s.contains("HUP"));
    assert!(s.contains("KILL"));
    assert!(s.contains("RTMIN"));
    assert!(s.contains("RTMAX"));
}

#[test]
fn list_single_signal_by_name_and_number() {
    let (rc, out, _) = kill(&["-l", "KILL"]);
    assert_eq!(rc, 0);
    assert_eq!(txt(&out), "9\n");
    let (rc, out, _) = kill(&["-l", "SIGKILL"]);
    assert_eq!(rc, 0);
    assert_eq!(txt(&out), "9\n");
    let (rc, out, _) = kill(&["-l", "9"]);
    assert_eq!(rc, 0);
    assert_eq!(txt(&out), "KILL\n");
    let (rc, out, _) = kill(&["-l", "0"]);
    assert_eq!(rc, 0);
    assert_eq!(txt(&out), "EXIT\n");
}

#[test]
fn list_realtime_range() {
    let (rc, out, _) = kill(&["-l", "RTMIN"]);
    assert_eq!(rc, 0);
    assert_eq!(txt(&out), "34\n");
    let (rc, out, _) = kill(&["-l", "RTMAX"]);
    assert_eq!(rc, 0);
    assert_eq!(txt(&out), "64\n");
    let (rc, out, _) = kill(&["-l", "34"]);
    assert_eq!(rc, 0);
    assert_eq!(txt(&out), "RTMIN\n");
    let (rc, out, _) = kill(&["-l", "64"]);
    assert_eq!(rc, 0);
    assert_eq!(txt(&out), "RTMAX\n");
}

#[test]
fn list_invalid_signal() {
    let (rc, _, err) = kill(&["-l", "BOGUS"]);
    assert_eq!(rc, 1);
    assert_eq!(txt(&err), "kill: ‘BOGUS’: invalid signal\n");
}

#[test]
fn table_mode() {
    let (rc, out, err) = kill(&["-t"]);
    assert_eq!(rc, 0);
    assert_eq!(err, b"");
    let s = txt(&out);
    assert!(s.contains("HUP"));
    assert!(s.contains("Trace/breakpoint trap"));
}

#[test]
fn send_to_nonexistent_pid() {
    let (rc, _, err) = kill(&["-0", "999999999"]);
    assert_eq!(rc, 1);
    assert!(txt(&err).contains("No such process"));
}

#[test]
fn invalid_process_id() {
    let (rc, _, err) = kill(&["99999999999999999999"]);
    assert_eq!(rc, 1);
    assert!(txt(&err).contains("invalid process id"));
}

#[test]
fn no_operands() {
    let (rc, _, err) = kill(&[]);
    assert_eq!(rc, 1);
    assert_eq!(
        txt(&err),
        "kill: no process ID specified\nTry 'kill --help' for more information.\n"
    );
}

#[test]
fn no_args_but_list_ok() {
    let (rc, out, _) = kill(&["--list"]);
    assert_eq!(rc, 0);
    assert!(!out.is_empty());
}

#[test]
fn invalid_option() {
    let (rc, _, err) = kill(&["-z"]);
    assert_eq!(rc, 1);
    assert_eq!(
        txt(&err),
        "kill: invalid option -- 'z'\nTry 'kill --help' for more information.\n"
    );
}

#[test]
fn unrecognized_long_option() {
    let (rc, _, err) = kill(&["--bogus"]);
    assert_eq!(rc, 1);
    assert_eq!(
        txt(&err),
        "kill: unrecognized option '--bogus'\nTry 'kill --help' for more information.\n"
    );
}

#[test]
fn ambiguous_long_option_empty_name() {
    let (rc, _, err) = kill(&["--=x"]);
    assert_eq!(rc, 1);
    let e = txt(&err);
    assert!(e.contains("is ambiguous; possibilities:"));
    assert!(e.contains("'--list'"));
    assert!(e.contains("'--signal'"));
    assert!(e.contains("'--table'"));
    assert!(e.contains("'--help'"));
    assert!(e.contains("'--version'"));
}

#[test]
fn signal_plus_list_conflict() {
    let (rc, _, err) = kill(&["-9", "-l"]);
    assert_eq!(rc, 1);
    assert_eq!(
        txt(&err),
        "kill: cannot combine signal with -l or -t\nTry 'kill --help' for more information.\n"
    );
}

#[test]
fn multiple_signals() {
    let (rc, _, err) = kill(&["-s", "TERM", "-s", "KILL", "1"]);
    assert_eq!(rc, 1);
    assert!(txt(&err).contains("multiple signals specified"));
}

#[test]
fn double_dash_operand() {
    // kill -- -9 → '-9' is an operand → pid -9 → ESRCH
    let (rc, _, err) = kill(&["--", "-9"]);
    assert_eq!(rc, 1);
    assert!(txt(&err).contains("No such process"));
}

#[test]
fn operand_permutation() {
    // kill x -9 → getopt permutation drops 'x'; '-9' becomes the
    // operand (pid -9 → ESRCH). Faithful to GNU getopt PERMUTE.
    let (rc, _, err) = kill(&["x", "-9"]);
    assert_eq!(rc, 1);
    assert!(txt(&err).contains("No such process"));
}

#[test]
fn version() {
    let (rc, out, err) = kill(&["--version"]);
    assert_eq!(rc, 0);
    assert_eq!(err, b"");
    let s = txt(&out);
    assert!(s.starts_with("kill (GNU coreutils) 9.4"));
    assert!(s.contains("GPLv3+"));
}

#[test]
fn help() {
    let (rc, out, err) = kill(&["--help"]);
    assert_eq!(rc, 0);
    assert_eq!(err, b"");
    let s = txt(&out);
    assert!(s.contains("Usage: kill"));
    assert!(s.contains("--signal=SIG"));
}
