//! Faithful port of the GNU coreutils cksum(1): digest.c
//! HASH_ALGO_CKSUM framework (all algorithms, --base64/--raw/
//! --untagged/--debug/-l/--tag + check mode) over crc_sum_stream
//! (cksum.c), bsd/sysv sums (sum.c), MD5, SHA-1, SHA-2, BLAKE2b, SM3.
#![allow(missing_docs)]
// SAFETY: unsafe is confined to libc FFI (locale/errno/fs ops),
// matching the established SigmaOS port pattern.
#![allow(unsafe_code)]

use std::sync::OnceLock;

// ------------------------------------------------------------------
// Locale detection (gnulib gettext_quote / MB_CUR_MAX)
// ------------------------------------------------------------------

/// Whether the locale codeset is UTF-8 (single-byte locales get ''
/// quotes and per-byte isprint checks, like MB_CUR_MAX == 1).
pub fn is_utf8_locale() -> bool {
    static UTF8: OnceLock<bool> = OnceLock::new();
    *UTF8.get_or_init(|| {
        // SAFETY: one-time locale probe at first use.
        unsafe {
            libc::setlocale(libc::LC_ALL, c"".as_ptr());
            let cs = libc::nl_langinfo(libc::CODESET);
            if cs.is_null() {
                return false;
            }
            let v = std::ffi::CStr::from_ptr(cs).to_string_lossy();
            let u = v.to_ascii_uppercase();
            u.contains("UTF-8") || u.contains("UTF8")
        }
    })
}

fn unibyte_locale() -> bool {
    !is_utf8_locale()
}

// ------------------------------------------------------------------
// quotearg: faithful port of quotearg_buffer_restyled for the styles
// pathchk needs (shell_escape+colon, shell_escape_always, locale).
// ------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq)]
enum QStyle {
    /// Resolved shell_always_quoting_style (all shell styles resolve
    /// to this inside quotearg_buffer_restyled).
    ShellAlways,
    /// c_quoting_style (single-quote restyle).
    CQuote,
    /// locale_quoting_style.
    Locale,
}

struct QState {
    out: Vec<u8>,
    elide: bool,
    style: QStyle,
    escaping: bool,
    pending_shell_escape_end: bool,
    encountered_single_quote: bool,
    all_compat: bool,
    unibyte: bool,
    qtt_colon: bool,
}

impl QState {
    #[inline]
    fn store(&mut self, c: u8) {
        self.out.push(c);
    }

    /// START_ESC — Err means C `goto force_outer_quoting_style`.
    fn start_esc(&mut self) -> Result<(), ()> {
        if self.elide {
            return Err(());
        }
        self.escaping = true;
        if self.style == QStyle::ShellAlways && !self.pending_shell_escape_end {
            self.store(b'\'');
            self.store(b'$');
            self.store(b'\'');
            self.pending_shell_escape_end = true;
        }
        self.store(b'\\');
        Ok(())
    }

    /// END_ESC — runs before every store_c.
    fn end_esc(&mut self) {
        if self.pending_shell_escape_end && !self.escaping {
            self.store(b'\'');
            self.store(b'\'');
            self.pending_shell_escape_end = false;
        }
    }
}

/// UTF-8 quote marks for locale_quoting_style (gettext_quote fallback).
fn locale_quotes() -> (&'static [u8], &'static [u8]) {
    if is_utf8_locale() {
        ("\u{2018}".as_bytes(), "\u{2019}".as_bytes())
    } else {
        (b"'", b"'")
    }
}

/// scan one char / multibyte sequence: (length, printable)
fn scan_mb(arg: &[u8], i: usize, unibyte: bool) -> (usize, bool) {
    if unibyte {
        let c = arg[i];
        return (1, (0x20..=0x7e).contains(&c));
    }
    let rest = &arg[i..];
    match std::str::from_utf8(rest) {
        Ok(s) => {
            let ch = s.chars().next().unwrap();
            (ch.len_utf8(), is_c32print(ch))
        }
        Err(e) => {
            let v = e.valid_up_to();
            if v > 0 {
                let ch = std::str::from_utf8(&rest[..v])
                    .unwrap()
                    .chars()
                    .next()
                    .unwrap();
                (ch.len_utf8(), is_c32print(ch))
            } else {
                (1, false)
            }
        }
    }
}

extern "C" {
    /// POSIX iswprint(3); wint_t is u32 on Linux.
    fn iswprint(wc: u32) -> i32;
}

/// gnulib c32isprint on glibc/Linux resolves to the system iswprint(3)
/// under the (already set) locale.
fn is_c32print(ch: char) -> bool {
    // SAFETY: iswprint is always safe to call; the locale was set by
    // is_utf8_locale() before any multibyte scan.
    unsafe { iswprint(ch as u32) != 0 }
}

/// Result of one quotearg_buffer_restyled pass: output bytes plus the
/// state variables that persist across C's `goto process_input`
/// re-run (pending_shell_escape_end, encountered_single_quote,
/// all_c_and_shell_quote_compat are declared before the label in
/// coreutils 9.4's quotearg.c and therefore carry over).
#[derive(Default)]
pub struct QResult {
    out: Vec<u8>,
    pending_end: bool,
    all_compat: bool,
    encountered_sq: bool,
}

/// One pass of quotearg_buffer_restyled.
/// `pending0` seeds pending_shell_escape_end (nonzero only on the
/// C-faithful re-run after the single-quote scan pass).
/// Err(()) == C `goto force_outer_quoting_style`.
fn quotearg_pass(
    arg: &[u8],
    elide: bool,
    style: QStyle,
    qtt_colon: bool,
    pending0: bool,
) -> Result<QResult, ()> {
    let n = arg.len();
    let (left_quote, right_quote) = if style == QStyle::Locale {
        locale_quotes()
    } else {
        (&b"'"[..], &b"'"[..])
    };
    // quote_string: c/shell styles use "'" (shell) or "\"" (c);
    // locale uses right_quote.
    let quote_string: &[u8] = match style {
        QStyle::CQuote => b"\"",
        QStyle::Locale => right_quote,
        _ => b"'",
    };
    // is_shell: C `quoting_style == shell_always_quoting_style` after
    // style resolution — true for both ShellAlways and CQuote? No:
    // CQuote is the literal c_quoting_style, not shell_always.
    let is_shell = style == QStyle::ShellAlways;

    let mut q = QState {
        out: Vec::new(),
        elide,
        style,
        escaping: false,
        pending_shell_escape_end: pending0,
        encountered_single_quote: false,
        all_compat: true,
        unibyte: unibyte_locale(),
        qtt_colon,
    };

    // ---- style-resolution switch ----
    match style {
        QStyle::CQuote => {
            if !elide {
                q.store(b'"');
            }
        }
        QStyle::Locale => {
            if !elide {
                for &b in left_quote {
                    q.store(b);
                }
            }
        }
        QStyle::ShellAlways => {
            if !elide {
                q.store(b'\'');
            }
        }
    }

    let mut i = 0usize;
    while i < n {
        q.escaping = false;
        let mut is_right_quote = false;
        // backslash_escapes && style != shell_always && quote_string_len
        // && memeq(arg+i, quote_string)
        if style != QStyle::ShellAlways
            && !quote_string.is_empty()
            && arg[i..].starts_with(quote_string)
        {
            if elide {
                return Err(());
            }
            is_right_quote = true;
        }

        let c = arg[i];
        let mut compat = false;
        let mut esc: Option<u8> = None;
        let mut mb: Option<(usize, bool)> = None;
        let mut pre: Option<&'static [u8]> = None;

        match c {
            0 => {
                q.start_esc()?;
                if style != QStyle::ShellAlways && i + 1 < n && arg[i + 1].is_ascii_digit() {
                    q.store(b'0');
                    q.store(b'0');
                }
                // c = '0' → store_c stores '0' after the escape prefix
                q.end_esc();
                q.store(b'0');
                if !compat {
                    q.all_compat = false;
                }
                i += 1;
                continue;
            }
            b'?' => {
                // trigraph split only for c_quoting_style with
                // QA_SPLIT_TRIGRAPHS — never set for our callers.
                if is_shell && elide {
                    return Err(());
                }
            }
            0x07 => esc = Some(b'a'),
            0x08 => esc = Some(b'b'),
            0x0c => esc = Some(b'f'),
            b'\n' => {
                if is_shell && elide {
                    return Err(());
                }
                esc = Some(b'n');
            }
            b'\r' => {
                if is_shell && elide {
                    return Err(());
                }
                esc = Some(b'r');
            }
            b'\t' => {
                if is_shell && elide {
                    return Err(());
                }
                esc = Some(b't');
            }
            0x0b => esc = Some(b'v'),
            b'\\' => {
                if is_shell {
                    if elide {
                        return Err(());
                    }
                    // goto store_c: raw backslash
                } else {
                    esc = Some(b'\\');
                }
            }
            b'{' | b'}' => {
                if n == 1 {
                    // isolated → falls into #/~ group → i==0 →
                    // space/special group
                    compat = true;
                    if is_shell && elide {
                        return Err(());
                    }
                }
            }
            b'#' | b'~' => {
                if i == 0 {
                    compat = true;
                    if is_shell && elide {
                        return Err(());
                    }
                }
            }
            b' ' => {
                compat = true;
                if is_shell && elide {
                    return Err(());
                }
            }
            b'!' | b'"' | b'$' | b'&' | b'(' | b')' | b'*' | b';' | b'<' | b'=' | b'>' | b'['
            | b'^' | b'`' | b'|' => {
                if is_shell && elide {
                    return Err(());
                }
            }
            b'\'' => {
                q.encountered_single_quote = true;
                compat = true;
                if is_shell {
                    if elide {
                        return Err(());
                    }
                    pre = Some(b"'\\'");
                    q.pending_shell_escape_end = false;
                }
            }
            b'%'
            | b'+'
            | b','
            | b'-'
            | b'.'
            | b'/'
            | b'0'..=b'9'
            | b'A'..=b'Z'
            | b']'
            | b'_'
            | b'a'..=b'z'
            | b':' => {
                compat = true;
            }
            _ => {
                mb = Some(scan_mb(arg, i, q.unibyte));
            }
        }

        if let Some((m, printable)) = mb {
            compat = printable;
            if 1 < m || (!printable) {
                // multibyte sequence or unprintable unibyte char
                let ilim = i + m;
                let mut j = i;
                let mut cc = arg[j];
                loop {
                    if !printable {
                        q.start_esc()?;
                        q.store(b'0' + (cc >> 6));
                        q.store(b'0' + ((cc >> 3) & 7));
                        cc = b'0' + (cc & 7);
                    } else if is_right_quote {
                        q.store(b'\\');
                        is_right_quote = false;
                    }
                    if ilim <= j + 1 {
                        break;
                    }
                    q.end_esc();
                    q.store(cc);
                    j += 1;
                    cc = arg[j];
                }
                q.end_esc();
                q.store(cc);
                if !compat {
                    q.all_compat = false;
                }
                i = j + 1;
                continue;
            }
        }

        // quote_these_too escape: consulted when
        // ((backslash_escapes && style != shell_always) || elide)
        // && quote_these_too && bit(c).  backslash_escapes and
        // quote_string_len are always true for our styles; only ':'
        // is ever flagged.
        if !is_right_quote && (!is_shell || elide) && q.qtt_colon && c == b':' {
            q.start_esc()?;
            q.end_esc();
            q.store(b':');
            if !compat {
                q.all_compat = false;
            }
            i += 1;
            continue;
        }

        if let Some(p) = pre {
            for &b in p {
                q.store(b);
            }
        }
        if esc.is_some() {
            q.start_esc()?;
        }
        q.end_esc();
        q.store(esc.unwrap_or(c));
        if !compat {
            q.all_compat = false;
        }
        i += 1;
    }

    if q.out.is_empty() && is_shell && elide {
        return Err(());
    }

    // closing quote_string
    if !elide {
        for &b in quote_string {
            q.store(b);
        }
    }
    Ok(QResult {
        out: q.out,
        pending_end: q.pending_shell_escape_end,
        all_compat: q.all_compat,
        encountered_sq: q.encountered_single_quote,
    })
}

/// Non-elide shell_always pass with the C-faithful single-quote
/// handling: a scan pass detects whether every character is compatible
/// with both C and shell quoting; if so the result is restyled to
/// c_quoting_style, otherwise the pass re-runs with
/// pending_shell_escape_end carried over from the scan.
fn quotearg_shell_full(arg: &[u8], qtt_colon: bool) -> Vec<u8> {
    let r = quotearg_pass(arg, false, QStyle::ShellAlways, qtt_colon, false).unwrap_or_default();
    if !r.encountered_sq {
        return r.out;
    }
    if r.all_compat {
        return quotearg_pass(arg, false, QStyle::CQuote, qtt_colon, false)
            .map(|x| x.out)
            .unwrap_or_default();
    }
    quotearg_pass(arg, false, QStyle::ShellAlways, qtt_colon, r.pending_end)
        .map(|x| x.out)
        .unwrap_or_default()
}

/// quotef(): shell-escape quoting with ':' in quote_these_too.
/// Used for file-name diagnostics (coreutils quotef).
pub fn quotef(name: &[u8]) -> Vec<u8> {
    match quotearg_pass(name, true, QStyle::ShellAlways, true, false) {
        Ok(v) => v.out,
        Err(()) => quotearg_shell_full(name, false),
    }
}

/// quoteaf(): shell_escape_always_quoting_style — always '…' quoted,
/// restyled to "…" when a single quote is the only problem.
pub fn quoteaf(name: &[u8]) -> Vec<u8> {
    quotearg_shell_full(name, false)
}

/// quote(): locale_quoting_style — always quoted, C-style escapes.
pub fn quote_locale(name: &[u8]) -> Vec<u8> {
    quotearg_pass(name, false, QStyle::Locale, false, false)
        .map(|x| x.out)
        .unwrap_or_default()
}
/// Mirrors gnulib `emit_ancillary_info`: returns true when the
/// effective LC_MESSAGES locale name starts with "en_" (English
/// locales suppress the --help translation-bugs line). Applies
/// `setlocale(LC_ALL, "")` first, like `initialize_main`.
pub fn lc_messages_is_en() -> bool {
    // SAFETY: setlocale with valid category and ""/NULL pointers is
    // always safe; the returned pointer is a static C string.
    unsafe {
        libc::setlocale(libc::LC_ALL, c"".as_ptr());
        let p = libc::setlocale(libc::LC_MESSAGES, std::ptr::null());
        if p.is_null() {
            return false;
        }
        std::ffi::CStr::from_ptr(p).to_bytes().starts_with(b"en_")
    }
}

use std::ffi::CStr;
#[cfg(unix)]
#[allow(dead_code)]
fn errno() -> i32 {
    // SAFETY: __errno_location is always available on Linux/glibc.
    unsafe { *libc::__errno_location() }
}

/// strerror(3) text for `errno`, matching error(3) output.
pub fn errno_str(e: i32) -> Vec<u8> {
    // SAFETY: strerror returns a pointer to a static C string.
    unsafe {
        let p = libc::strerror(e);
        if p.is_null() {
            Vec::new()
        } else {
            CStr::from_ptr(p).to_bytes().to_vec()
        }
    }
}

#[allow(dead_code)]
fn c_str(bytes: &[u8]) -> std::ffi::CString {
    std::ffi::CString::new(bytes).expect("argv strings cannot contain NUL")
}

/// Copy a possibly-null C string into owned bytes.
#[allow(dead_code)]
unsafe fn cstr_bytes(p: *const libc::c_char) -> Option<Vec<u8>> {
    if p.is_null() {
        None
    } else {
        Some(CStr::from_ptr(p).to_bytes().to_vec())
    }
}

fn errno_val() -> i32 {
    // SAFETY: __errno_location.
    unsafe { *libc::__errno_location() }
}
fn stderr_write(b: &[u8]) {
    // SAFETY: write stderr.
    unsafe {
        libc::write(libc::STDERR_FILENO, b.as_ptr() as *const _, b.len());
    }
}

fn stdout_write(b: &[u8]) {
    // SAFETY: write stdout.
    unsafe {
        libc::write(libc::STDOUT_FILENO, b.as_ptr() as *const _, b.len());
    }
}

// ==================================================================
// sig2str.c / operand2sig.c — signal name machinery
// ==================================================================

const SIGNUM_BOUND: i64 = 64;
// glibc Linux: kernel reserves 32,33 → user RT range is 34..=64.
const SIGRTMIN: i32 = 34;
const SIGRTMAX: i32 = 64;

// numname_table: GNU order, Linux-defined SIG* only.
// Duplicates keep GNU's first-match-wins semantics.
const NUMNAME_TABLE: &[(i32, &str)] = &[
    (1, "HUP"),
    (2, "INT"),
    (3, "QUIT"),
    (4, "ILL"),
    (5, "TRAP"),
    (6, "ABRT"),
    (8, "FPE"),
    (9, "KILL"),
    (11, "SEGV"),
    (7, "BUS"),
    (13, "PIPE"),
    (14, "ALRM"),
    (15, "TERM"),
    (10, "USR1"),
    (12, "USR2"),
    (17, "CHLD"),
    (23, "URG"),
    (19, "STOP"),
    (20, "TSTP"),
    (18, "CONT"),
    (21, "TTIN"),
    (22, "TTOU"),
    // XSI
    (31, "SYS"),
    (29, "POLL"),
    (26, "VTALRM"),
    (27, "PROF"),
    (24, "XCPU"),
    (25, "XFSZ"),
    // Unix Version 7
    (6, "IOT"),
    // Unix System V
    (17, "CLD"),
    (30, "PWR"),
    // GNU/Linux 2.2 and Solaris 8
    (29, "LOST"),
    (28, "WINCH"),
    // GNU/Linux 2.2
    (29, "IO"),
    (16, "STKFLT"),
    // Korn shell and Bash
    (0, "EXIT"),
];

fn is_digit(c: u8) -> bool {
    (c as u32).wrapping_sub(b'0' as u32) <= 9
}

/// strtol(s,&end,10) prefix: skip isspace, optional sign, digits.
/// Returns (value, end_index); end_index==0 means no conversion
/// (strtol leaves endp at the original pointer). None on ERANGE.
fn strtol_prefix(s: &[u8]) -> Option<(i64, usize)> {
    let mut i = 0usize;
    while i < s.len() && matches!(s[i], b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r') {
        i += 1;
    }
    let neg = if i < s.len() && s[i] == b'-' {
        i += 1;
        true
    } else {
        if i < s.len() && s[i] == b'+' {
            i += 1;
        }
        false
    };
    // Accumulate negatively so i64::MIN is representable.
    let mut v: i64 = 0;
    let mut any = false;
    while i < s.len() && s[i].is_ascii_digit() {
        any = true;
        v = v.checked_mul(10)?.checked_sub((s[i] - b'0') as i64)?;
        i += 1;
    }
    if !any {
        return Some((0, 0));
    }
    Some((if neg { v } else { -v }, i))
}

/// strtol(s,&end,10) requiring *end=='\0'; returns value or None.
fn strtol_full(s: &[u8]) -> Option<i64> {
    let n = strtol_prefix(s)?;
    if n.1 == s.len() {
        Some(n.0)
    } else {
        None
    }
}

/// strtol on a suffix requiring full consumption → value or None.
fn strtol_suffix(s: &[u8]) -> Option<i64> {
    strtol_full(s)
}

/// str2signum: name/number → signum or -1.
fn str2signum(signame: &[u8]) -> i32 {
    if signame.first().is_some_and(|&c| is_digit(c)) {
        match strtol_full(signame) {
            Some(n) if n <= SIGNUM_BOUND => n as i32,
            _ => -1,
        }
    } else {
        for &(num, name) in NUMNAME_TABLE {
            if name.as_bytes() == signame {
                return num;
            }
        }
        let (rtmin, rtmax) = (SIGRTMIN, SIGRTMAX);
        if rtmin > 0 && signame.starts_with(b"RTMIN") {
            if let Some(n) = strtol_suffix(&signame[5..]) {
                if (0..=(rtmax - rtmin) as i64).contains(&n) {
                    return rtmin + n as i32;
                }
            }
        } else if rtmax > 0 && signame.starts_with(b"RTMAX") {
            if let Some(n) = strtol_suffix(&signame[5..]) {
                if ((rtmin - rtmax) as i64..=0).contains(&n) {
                    return rtmax + n as i32;
                }
            }
        }
        -1
    }
}

/// sig2str: signum → name, None on failure.
fn sig2str(signum: i32) -> Option<String> {
    for &(num, name) in NUMNAME_TABLE {
        if num == signum {
            return Some(name.to_string());
        }
    }
    let (rtmin, rtmax) = (SIGRTMIN, SIGRTMAX);
    if !(rtmin <= signum && signum <= rtmax) {
        return None;
    }
    let (base, prefix) = if signum <= rtmin + (rtmax - rtmin) / 2 {
        (rtmin, "RTMIN")
    } else {
        (rtmax, "RTMAX")
    };
    let delta = signum - base;
    if delta == 0 {
        Some(prefix.to_string())
    } else {
        Some(format!(
            "{}{}{}",
            prefix,
            if delta > 0 { "+" } else { "-" },
            delta.abs()
        ))
    }
}

/// str2sig: name → signum via str2signum.
fn str2sig(signame: &[u8]) -> Option<i32> {
    let n = str2signum(signame);
    if n < 0 {
        None
    } else {
        Some(n)
    }
}

fn invalid_signal(prog: &[u8], operand: &[u8]) {
    let mut m = prog.to_vec();
    m.extend_from_slice(b": ");
    m.extend_from_slice(&quote_locale(operand));
    m.extend_from_slice(b": invalid signal\n");
    stderr_write(&m);
}

/// operand2sig: operand → (signum, signame); prints "invalid signal".
fn operand2sig(prog: &[u8], operand: &[u8]) -> Option<(i32, String)> {
    let signum: i32;
    if operand.first().is_some_and(|&c| is_digit(c)) {
        // strtol full-string, errno/overflow and int-truncation checks,
        // then exit-status mask: >=0xFF → &0xFF else &0x7F.
        match strtol_full(operand) {
            Some(l) if l == l as i32 as i64 => {
                let n0 = l as i32;
                signum = n0 & if n0 >= 0xFF { 0xFF } else { 0x7F };
            }
            _ => {
                invalid_signal(prog, operand);
                return None;
            }
        }
    } else {
        // ASCII-upcase (C locale), then str2sig, then optional "SIG" prefix.
        let upcased: Vec<u8> = operand
            .iter()
            .map(|&c| {
                if c.is_ascii_lowercase() {
                    c - b'a' + b'A'
                } else {
                    c
                }
            })
            .collect();
        signum = match str2sig(&upcased) {
            Some(n) => n,
            None => {
                if upcased.len() > 3 && &upcased[..3] == b"SIG" {
                    match str2sig(&upcased[3..]) {
                        Some(n) => n,
                        None => {
                            invalid_signal(prog, operand);
                            return None;
                        }
                    }
                } else {
                    invalid_signal(prog, operand);
                    return None;
                }
            }
        };
    }
    match sig2str(signum) {
        Some(name) => Some((signum, name)),
        None => {
            invalid_signal(prog, operand);
            None
        }
    }
}

// ==================================================================
// kill.c — list_signals / send_signals / main flow
// ==================================================================

const KILL_HELP: &str = concat!(
    "Usage: %s [-s SIGNAL | -SIGNAL] PID...\n",
    "  or:  %s -l [SIGNAL]...\n",
    "  or:  %s -t [SIGNAL]...\n",
    "Send signals to processes, or list signals.\n",
    "\n",
    "Mandatory arguments to long options are mandatory for short options too.\n",
    "  -s, --signal=SIGNAL, -SIGNAL\n",
    "                   specify the name or number of the signal to be sent\n",
    "  -l, --list       list signal names, or convert signal names to/from numbers\n",
    "  -t, --table      print a table of signal information\n",
    "      --help        display this help and exit\n",
    "      --version     output version information and exit\n",
    "\n",
    "SIGNAL may be a signal name like 'HUP', or a signal number like '1',\n",
    "or the exit status of a process terminated by a signal.\n",
    "PID is an integer; if negative it identifies a process group.\n",
    "\n",
    "NOTE: your shell may have its own version of kill, which usually supersedes\n",
    "the version described here.  Please refer to your shell's documentation\n",
    "for details about the options it supports.\n",
    "\n",
    "GNU coreutils online help: <https://www.gnu.org/software/coreutils/>\n",
    "Full documentation <https://www.gnu.org/software/coreutils/kill>\n",
    "or available locally via: info '(coreutils) kill invocation'\n",
);

const KILL_VERSION: &str = "kill (GNU coreutils) 9.4\n\
Copyright (C) 2023 Free Software Foundation, Inc.\n\
License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.\n\
This is free software: you are free to change and redistribute it.\n\
There is NO WARRANTY, to the extent permitted by law.\n\
\n\
Written by Paul Eggert.\n";

fn usage_success(prog: &[u8]) -> ! {
    let mut out = Vec::new();
    let mut rest = KILL_HELP.as_bytes();
    while let Some(i) = rest.windows(2).position(|w| w == b"%s") {
        out.extend_from_slice(&rest[..i]);
        out.extend_from_slice(prog);
        rest = &rest[i + 2..];
    }
    out.extend_from_slice(rest);
    if !lc_messages_is_en() {
        let marker = b"\nGNU coreutils online help:";
        if let Some(i) = out.windows(marker.len()).position(|w| w == marker) {
            let tail: Vec<u8> = out.split_off(i + 1);
            out.extend_from_slice(
                b"Report any translation bugs to <https://translationproject.org/team/>\n",
            );
            out.extend_from_slice(&tail);
        } else {
            out.extend_from_slice(
                b"Report any translation bugs to <https://translationproject.org/team/>\n",
            );
        }
    }
    stdout_write(&out);
    std::process::exit(0);
}

fn usage_fail(prog: &[u8]) -> ! {
    let mut t = b"Try '".to_vec();
    t.extend_from_slice(prog);
    t.extend_from_slice(b" --help' for more information.\n");
    stderr_write(&t);
    std::process::exit(1);
}

/// print_table_row: "%*d %-*s %s\n"
fn print_table_row(num_width: usize, signum: i32, name_width: usize, signame: &str) {
    // SAFETY: strsignal FFI.
    let desc = unsafe {
        let p = libc::strsignal(signum);
        if p.is_null() {
            None
        } else {
            Some(std::ffi::CStr::from_ptr(p).to_bytes().to_vec())
        }
    };
    let desc = desc.unwrap_or_else(|| b"?".to_vec());
    let mut out = format!(
        "{:>width$} {:<nw$} ",
        signum,
        signame,
        width = num_width,
        nw = name_width
    )
    .into_bytes();
    out.extend_from_slice(&desc);
    out.push(b'\n');
    stdout_write(&out);
}

/// list_signals(table, argv-or-None) → exit status.
fn list_signals(prog: &[u8], table: bool, args: Option<&[Vec<u8>]>) -> i32 {
    let mut status = 0i32;
    if table {
        // num_width = digits of SIGNUM_BOUND; name_width = max sig2str len.
        let mut num_width = 1usize;
        let mut nn = SIGNUM_BOUND;
        while nn >= 10 {
            num_width += 1;
            nn /= 10;
        }
        let mut name_width = 0usize;
        for signum in 1..=SIGNUM_BOUND as i32 {
            if let Some(name) = sig2str(signum) {
                name_width = name_width.max(name.len());
            }
        }
        match args {
            Some(argv) => {
                for a in argv {
                    match operand2sig(prog, a) {
                        Some((signum, signame)) => {
                            print_table_row(num_width, signum, name_width, &signame)
                        }
                        None => status = 1,
                    }
                }
            }
            None => {
                for signum in 1..=SIGNUM_BOUND as i32 {
                    if let Some(signame) = sig2str(signum) {
                        print_table_row(num_width, signum, name_width, &signame);
                    }
                }
            }
        }
    } else {
        match args {
            Some(argv) => {
                for a in argv {
                    match operand2sig(prog, a) {
                        Some((signum, signame)) => {
                            if a.first().is_some_and(|&c| is_digit(c)) {
                                stdout_write(signame.as_bytes());
                                stdout_write(b"\n");
                            } else {
                                stdout_write(format!("{signum}\n").as_bytes());
                            }
                        }
                        None => status = 1,
                    }
                }
            }
            None => {
                for signum in 1..=SIGNUM_BOUND as i32 {
                    if let Some(signame) = sig2str(signum) {
                        stdout_write(signame.as_bytes());
                        stdout_write(b"\n");
                    }
                }
            }
        }
    }
    status
}

/// send_signals(signum, argv) → exit status.
fn send_signals(prog: &[u8], signum: i32, argv: &[Vec<u8>]) -> i32 {
    let mut status = 0i32;
    for arg in argv {
        // strtoimax(arg,&endp,10): errno==ERANGE || ckd_add(pid,n,0)
        // || arg==endp || *endp -> invalid process id.
        let parsed = strtoimax_full(arg);
        let ok = match parsed {
            Some((n, end)) => {
                end > 0 && end == arg.len() && n >= i32::MIN as i64 && n <= i32::MAX as i64
            }
            None => false,
        };
        if !ok {
            let mut m = prog.to_vec();
            m.extend_from_slice(b": ");
            m.extend_from_slice(&quote_locale(arg));
            m.extend_from_slice(b": invalid process id\n");
            stderr_write(&m);
            status = 1;
            continue;
        }
        let pid = parsed.unwrap().0 as i32;
        // SAFETY: kill(2).
        if unsafe { libc::kill(pid, signum) } != 0 {
            let e = errno_val();
            let mut m = prog.to_vec();
            m.extend_from_slice(b": ");
            m.extend_from_slice(&quote_locale(arg));
            m.extend_from_slice(b": ");
            m.extend_from_slice(&errno_str(e));
            m.push(b'\n');
            stderr_write(&m);
            status = 1;
        }
    }
    status
}

/// strtoimax base-10 prefix (== strtol on this platform); returns
/// (value, end_index), end_index==0 on no conversion, None on ERANGE.
fn strtoimax_full(s: &[u8]) -> Option<(i64, usize)> {
    strtol_prefix(s)
}

// ==================================================================
// kill.c main() — faithful glibc getopt_long state machine
// (posix/getopt.c: exchange/advance/process_long_option ported)
// ==================================================================

const GETOPT_HELP_CHAR: i32 = -2;
const GETOPT_VERSION_CHAR: i32 = -3;

struct LongOpt {
    name: &'static [u8],
    has_arg: u8, // 0 none, 1 required
    val: i32,
}

const LONGOPTS: &[LongOpt] = &[
    LongOpt {
        name: b"list",
        has_arg: 0,
        val: b'l' as i32,
    },
    LongOpt {
        name: b"signal",
        has_arg: 1,
        val: b's' as i32,
    },
    LongOpt {
        name: b"table",
        has_arg: 0,
        val: b't' as i32,
    },
    LongOpt {
        name: b"help",
        has_arg: 0,
        val: GETOPT_HELP_CHAR,
    },
    LongOpt {
        name: b"version",
        has_arg: 0,
        val: GETOPT_VERSION_CHAR,
    },
];

/// One getopt result for kill's dispatch.
struct GOut {
    c: i32,
    /// attached/next-element argument bytes (required-arg opts, and
    /// optional-arg letters when rest-of-element exists)
    optarg: Option<Vec<u8>>,
    /// for optional-arg letters: byte offset in the element where C's
    /// optarg points (None when optarg was NULL → element end)
    optarg_elem_off: Option<usize>,
    /// the whole option element (argv[optind-1] at return time)
    elem: Vec<u8>,
}

enum GStep {
    Opt(GOut),
    Done,
}

/// Faithful port of glibc getopt state. `perm[k]` is the args index
/// sitting at argv position k+1 (argv[0]=prog is implicit).
struct GOpt {
    perm: Vec<usize>,
    argc: usize, // args.len() + 1
    optind: usize,
    first_nonopt: usize,
    last_nonopt: usize,
    /// (perm index, byte pos) of next unconsumed option char
    nextchar: Option<(usize, usize)>,
    posix: bool,
}

impl GOpt {
    fn new(args: &[Vec<u8>], posix: bool) -> Self {
        GOpt {
            perm: (0..args.len()).collect(),
            argc: args.len() + 1,
            optind: 1,
            first_nonopt: 1,
            last_nonopt: 1,
            nextchar: None,
            posix,
        }
    }

    fn elem<'a>(&self, args: &'a [Vec<u8>], argv_idx: usize) -> &'a [u8] {
        &args[self.perm[argv_idx - 1]]
    }

    /// NONOPTION_P: doesn't start with '-' or is exactly "-".
    fn nonoption_p(&self, args: &[Vec<u8>], argv_idx: usize) -> bool {
        let e = self.elem(args, argv_idx);
        e.first() != Some(&b'-') || e.len() == 1
    }

    /// exchange(): swap nonopt block [first_nonopt,last_nonopt) with
    /// processed-option block [last_nonopt,optind), all argv indices.
    fn exchange(&mut self) {
        let (mut bottom, middle, mut top) =
            (self.first_nonopt - 1, self.last_nonopt - 1, self.optind - 1);
        while top > middle && middle > bottom {
            if top - middle > middle - bottom {
                let len = middle - bottom;
                for i in 0..len {
                    self.perm.swap(bottom + i, top - (middle - bottom) + i);
                }
                top -= len;
            } else {
                let len = top - middle;
                for i in 0..len {
                    self.perm.swap(bottom + i, middle + i);
                }
                bottom += len;
            }
        }
        self.first_nonopt += self.optind - self.last_nonopt;
        self.last_nonopt = self.optind;
    }

    /// The advance-to-next-element block of _getopt_internal_r.
    /// Returns: Some(step) when an option result/error/done is ready,
    /// None when nextchar was set for short-option processing.
    fn advance(&mut self, args: &[Vec<u8>], argv0: &[u8]) -> Result<Option<GStep>, ()> {
        if self.last_nonopt > self.optind {
            self.last_nonopt = self.optind;
        }
        if self.first_nonopt > self.optind {
            self.first_nonopt = self.optind;
        }

        if !self.posix {
            // PERMUTE
            if self.first_nonopt != self.last_nonopt && self.last_nonopt != self.optind {
                self.exchange();
            } else if self.last_nonopt != self.optind {
                self.first_nonopt = self.optind;
            }
            while self.optind < self.argc && self.nonoption_p(args, self.optind) {
                self.optind += 1;
            }
            self.last_nonopt = self.optind;
        }

        // "--" ends options
        if self.optind != self.argc && self.elem(args, self.optind) == b"--" {
            self.optind += 1;
            if !self.posix {
                if self.first_nonopt != self.last_nonopt && self.last_nonopt != self.optind {
                    self.exchange();
                } else if self.first_nonopt == self.last_nonopt {
                    self.first_nonopt = self.optind;
                }
                self.last_nonopt = self.argc;
            }
            self.optind = self.argc;
        }

        if self.optind == self.argc {
            if self.first_nonopt != self.last_nonopt {
                self.optind = self.first_nonopt;
            }
            return Ok(Some(GStep::Done));
        }

        if self.nonoption_p(args, self.optind) {
            if self.posix {
                return Ok(Some(GStep::Done));
            }
            // RETURN_IN_ORDER unreachable for this optstring
            return Err(());
        }

        // option element found
        let e = self.elem(args, self.optind);
        if e.len() > 1 && e[1] == b'-' {
            // "--foo" is always a long option ("--" handled above)
            self.nextchar = Some((self.optind - 1, 2));
            return self.process_long(args, argv0).map(Some);
        }
        // short option cluster
        self.nextchar = Some((self.optind - 1, 1));
        Ok(None)
    }

    /// process_long_option: nextchar points at name start (after "--").
    fn process_long(&mut self, args: &[Vec<u8>], argv0: &[u8]) -> Result<GStep, ()> {
        let (pidx, cpos) = self.nextchar.take().unwrap();
        let aidx = self.perm[pidx];
        let elem = args[aidx].clone();
        // nameend: scan from cpos until '=' or end
        let mut nameend = cpos;
        while nameend < elem.len() && elem[nameend] != b'=' {
            nameend += 1;
        }
        let name = &elem[cpos..nameend];
        let namelen = name.len();
        let rest = &elem[cpos..]; // nextchar to NUL for messages

        // exact match
        let mut pfound: Option<&LongOpt> = None;
        for p in LONGOPTS {
            if p.name.len() == namelen && p.name[..namelen] == *name {
                pfound = Some(p);
                break;
            }
        }

        if pfound.is_none() {
            // abbreviations: first nonexact match + differing later ones
            let mut ambig_set = 0u8;
            let mut any_diff = false;
            let mut f: Option<&LongOpt> = None;
            for (idx, p) in LONGOPTS.iter().enumerate() {
                if p.name.len() >= namelen && p.name[..namelen] == *name {
                    match f {
                        None => {
                            f = Some(p);
                            ambig_set |= 1 << idx;
                        }
                        Some(first) if p.has_arg != first.has_arg || p.val != first.val => {
                            ambig_set |= 1 << idx;
                            any_diff = true;
                        }
                        _ => {}
                    }
                }
            }
            if any_diff {
                let mut msg = argv0.to_vec();
                msg.extend_from_slice(b": option '--");
                msg.extend_from_slice(rest);
                msg.extend_from_slice(b"' is ambiguous; possibilities:");
                for (idx, p) in LONGOPTS.iter().enumerate() {
                    if ambig_set & (1 << idx) != 0 {
                        msg.extend_from_slice(b" '--");
                        msg.extend_from_slice(p.name);
                        msg.push(b'\'');
                    }
                }
                msg.push(b'\n');
                stderr_write(&msg);
                self.optind += 1;
                return Err(());
            }
            pfound = f;
        }

        let p = match pfound {
            Some(p) => p,
            None => {
                let mut msg = argv0.to_vec();
                msg.extend_from_slice(b": unrecognized option '--");
                msg.extend_from_slice(rest);
                msg.push(b'\'');
                msg.push(b'\n');
                stderr_write(&msg);
                self.optind += 1;
                return Err(());
            }
        };

        // matched: consume element
        self.optind += 1;

        let optarg: Option<Vec<u8>>;
        if nameend < elem.len() {
            // '=' present
            if p.has_arg == 1 {
                optarg = Some(elem[nameend + 1..].to_vec());
            } else {
                let mut m = argv0.to_vec();
                m.extend_from_slice(b": option '--");
                m.extend_from_slice(p.name);
                m.extend_from_slice(b"' doesn't allow an argument\n");
                stderr_write(&m);
                return Err(());
            }
        } else if p.has_arg == 1 {
            if self.optind < self.argc {
                let naidx = self.perm[self.optind - 1];
                optarg = Some(args[naidx].clone());
                self.optind += 1;
            } else {
                let mut m = argv0.to_vec();
                m.extend_from_slice(b": option '--");
                m.extend_from_slice(p.name);
                m.extend_from_slice(b"' requires an argument\n");
                stderr_write(&m);
                return Err(());
            }
        } else {
            optarg = None;
        }

        Ok(GStep::Opt(GOut {
            c: p.val,
            optarg,
            optarg_elem_off: None,
            elem,
        }))
    }

    /// One _getopt_internal_r step for short options.
    /// nextchar must be set (by advance).
    fn next_short(&mut self, args: &[Vec<u8>], argv0: &[u8]) -> Result<GStep, ()> {
        let (pidx, mut cpos) = self.nextchar.take().unwrap();
        let aidx = self.perm[pidx];
        let elem = args[aidx].clone();
        let c = elem[cpos];
        cpos += 1;
        self.nextchar = if cpos < elem.len() {
            Some((pidx, cpos))
        } else {
            None
        };
        // "Increment optind when we start to process its last character."
        if cpos >= elem.len() {
            self.optind += 1;
        }

        let cls = optclass(c);
        if cls == 0 {
            let mut msg = argv0.to_vec();
            msg.extend_from_slice(b": invalid option -- '");
            msg.push(c);
            msg.push(b'\'');
            msg.push(b'\n');
            stderr_write(&msg);
            return Err(());
        }

        match cls {
            1 => {
                // optional arg (::)
                let (optarg, off) = if cpos < elem.len() {
                    // rest of element is the arg; element consumed
                    self.optind += 1;
                    self.nextchar = None;
                    (Some(elem[cpos..].to_vec()), Some(cpos))
                } else {
                    (None, None)
                };
                Ok(GStep::Opt(GOut {
                    c: c as i32,
                    optarg,
                    optarg_elem_off: off,
                    elem,
                }))
            }
            2 => Ok(GStep::Opt(GOut {
                c: c as i32,
                optarg: None,
                optarg_elem_off: None,
                elem,
            })),
            _ => {
                // required arg (:)
                let optarg = if cpos < elem.len() {
                    self.optind += 1;
                    self.nextchar = None;
                    elem[cpos..].to_vec()
                } else if self.optind < self.argc {
                    let naidx = self.perm[self.optind - 1];
                    let v = args[naidx].clone();
                    self.optind += 1;
                    v
                } else {
                    let mut msg = argv0.to_vec();
                    msg.extend_from_slice(b": option requires an argument -- '");
                    msg.push(c);
                    msg.push(b'\'');
                    msg.push(b'\n');
                    stderr_write(&msg);
                    return Err(());
                };
                Ok(GStep::Opt(GOut {
                    c: c as i32,
                    optarg: Some(optarg),
                    optarg_elem_off: None,
                    elem,
                }))
            }
        }
    }

    /// One full getopt step.
    fn step(&mut self, args: &[Vec<u8>], argv0: &[u8]) -> Result<GStep, ()> {
        if self.nextchar.is_none() {
            if let Some(s) = self.advance(args, argv0)? {
                return Ok(s);
            }
            // nextchar now set → fall through to next_short
        }
        self.next_short(args, argv0)
    }
}

fn optclass(c: u8) -> u8 {
    // 0=invalid, 1=optional-arg letter/digit, 2=no-arg lLt, 3=required n/s
    match c {
        b'0'..=b'9' => 1,
        b'A'..=b'Z' => {
            if c == b'L' {
                2
            } else {
                1
            }
        }
        b'l' | b't' => 2,
        b'n' | b's' => 3,
        _ => 0,
    }
}

/// Apply 'l'/'L'/'t' list/table actions (shared by short+long).
fn apply_long(code: i32, prog: &[u8], list: &mut bool, table: &mut bool) {
    match code {
        c if c == b'l' as i32 => {
            if *list {
                let mut m = prog.to_vec();
                m.extend_from_slice(b": multiple -l or -t options specified\n");
                stderr_write(&m);
                usage_fail(prog);
            }
            *list = true;
        }
        c if c == b't' as i32 || c == b'L' as i32 => {
            *table = true;
            if *list {
                let mut m = prog.to_vec();
                m.extend_from_slice(b": multiple -l or -t options specified\n");
                stderr_write(&m);
                usage_fail(prog);
            }
            *list = true;
        }
        _ => {}
    }
}

pub fn kill_run(prog: &[u8], argv0: &[u8], args: &[Vec<u8>]) -> ! {
    let posix = std::env::var_os("POSIXLY_CORRECT").is_some();
    let mut g = GOpt::new(args, posix);
    let mut list = false;
    let mut table = false;
    let mut signum: i32 = -1;
    let mut operands: Vec<Vec<u8>> = Vec::new();
    let mut got_operands = false;

    macro_rules! apply_signal {
        ($optarg:expr) => {{
            if signum >= 0 {
                let mut m = prog.to_vec();
                m.extend_from_slice(b": ");
                m.extend_from_slice(&quote_locale($optarg));
                m.extend_from_slice(b": multiple signals specified\n");
                stderr_write(&m);
                usage_fail(prog);
            }
            match operand2sig(prog, $optarg) {
                Some((sn, _)) => signum = sn,
                None => usage_fail(prog),
            }
        }};
    }

    // signal-letter shared tail (kill.c FALLTHROUGH chain):
    // optarg fixups then operand2sig.
    macro_rules! signal_spec {
        ($c:expr, $optarg:expr, $off:expr, $elem:expr) => {{
            // C: if (!optarg) optarg = argv[optind-1] + strlen(...)
            //    if (optarg != argv[optind-1] + 2) → invalid option -- %c
            //    optarg--
            // For optional-arg letters optarg is element-relative:
            // effective offset = off.unwrap_or(elem.len()); must == 2.
            let eff = $off.unwrap_or($elem.len());
            if eff != 2 {
                let mut m = prog.to_vec();
                m.extend_from_slice(b": invalid option -- ");
                m.push($c as u8);
                m.push(b'\n');
                stderr_write(&m);
                usage_fail(prog);
            }
            // optarg-- → operand is elem[1..]
            let sig: Vec<u8> = $elem[1..].to_vec();
            apply_signal!(&sig);
        }};
    }

    loop {
        let step = match g.step(args, argv0) {
            Ok(s) => s,
            Err(()) => usage_fail(prog),
        };
        let out = match step {
            GStep::Done => break,
            GStep::Opt(o) => o,
        };
        let c = out.c;

        if (0x30..=0x39).contains(&c) {
            // digit option
            if g.optind != 2 {
                g.optind -= 1;
                operands = g.perm[g.optind - 1..]
                    .iter()
                    .map(|&p| args[p].clone())
                    .collect();
                got_operands = true;
                break;
            }
            signal_spec!(c, out.optarg, out.optarg_elem_off, out.elem);
        } else if (0x41..=0x5a).contains(&c) && c != b'L' as i32 {
            // signal letter A-Z except L
            signal_spec!(c, out.optarg, out.optarg_elem_off, out.elem);
        } else if c == b'l' as i32 || c == b't' as i32 || c == b'L' as i32 {
            apply_long(c, prog, &mut list, &mut table);
        } else if c == b'n' as i32 || c == b's' as i32 {
            let arg = out.optarg.unwrap();
            apply_signal!(&arg);
        } else if c == GETOPT_HELP_CHAR {
            usage_success(prog);
        } else if c == GETOPT_VERSION_CHAR {
            stdout_write(KILL_VERSION.as_bytes());
            std::process::exit(0);
        } else {
            usage_fail(prog);
        }
    }

    if !got_operands {
        operands = g.perm[g.optind - 1..]
            .iter()
            .map(|&p| args[p].clone())
            .collect();
    }

    // post-loop dispatch (kill.c no_more_options)
    if signum < 0 {
        signum = 15; // SIGTERM
    } else if list {
        let mut m = prog.to_vec();
        m.extend_from_slice(b": cannot combine signal with -l or -t\n");
        stderr_write(&m);
        usage_fail(prog);
    }
    if !list && operands.is_empty() {
        let mut m = prog.to_vec();
        m.extend_from_slice(b": no process ID specified\n");
        stderr_write(&m);
        usage_fail(prog);
    }
    let status = if list {
        list_signals(
            prog,
            table,
            if operands.is_empty() {
                None
            } else {
                Some(&operands)
            },
        )
    } else {
        send_signals(prog, signum, &operands)
    };
    std::process::exit(status);
}
