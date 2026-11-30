//! Observation batching over one remote command (DESIGN §69).
//!
//! Plan and audit observe the target with many small read-only commands, and
//! over SSH every command is its own exec channel: a few network round trips
//! each, which dominate the wall time. A *batch* runs several of those very
//! commands inside one remote `/bin/sh` invocation and returns every item's
//! own standard output, standard error and exit status in a strictly framed
//! response. The parsed result of an item is a byte-for-byte reconstruction
//! of the [`Output`] the item would have produced as a separate command; the
//! existing interpretation code then reads it unchanged.
//!
//! Safety properties (all enforced here and pinned by tests):
//!
//! * **No interpolation.** The script is a constant. The item command is the
//!   exact text [`crate::executor::build_remote_command_with`] produces for
//!   the item's request without its last argument (every word single-quoted),
//!   and the last argument of each item is passed as a positional parameter
//!   and referenced only as `"$a"`. Recipe values never become shell syntax.
//! * **Strict framing.** For item `k` (1-based) the response holds exactly
//!   the lines `I k`, `O <base64 stdout> <encoder status>` and
//!   `E <base64 (stderr, LF, exit status)> <encoder status>`, then one final
//!   `Z n`. Anything else — a missing, duplicate, reordered, extra, truncated
//!   or malformed record, an encoder failure, a non-UTF-8 or non-ASCII byte, a
//!   non-zero script status, any standard error of the script itself, or a
//!   truncated capture — rejects the **whole** batch ([`BatchError`]).
//! * **Per-item status.** Each item keeps its own exit status. An item whose
//!   status could be a shell report of a signal or of a command that could
//!   not run (126 and above), or whose output exceeds what the single
//!   command could have captured, is not accepted (`None`): that item is
//!   observed again by the ordinary per-resource command.
//! * **Bounded.** At most [`MAX_ITEMS`] items and [`MAX_COMMAND_BYTES`] of
//!   command text per batch; the response is bounded by the executor's
//!   capture limit (a truncated response is rejected).
//!
//! A rejected batch or a refused item is never a result: the caller simply
//! has nothing cached and the ordinary per-resource command runs, with its
//! own strict interpretation. A batch can therefore make an observation
//! faster, never different, and never turn an anomaly into success.

use crate::executor::{Completion, ExecRequest, Output, MAX_CAPTURE};
use crate::targetfs::b64_decode;

/// The remote interpreter of a batch.
pub const SHELL: &str = "/bin/sh";
/// `$0` of the batch script (shown in process listings on the target).
pub const ARGV0: &str = "sinter-observe-batch";
/// Most items in one batch.
pub const MAX_ITEMS: usize = 128;
/// Most bytes of item command text plus quoted items in one batch (the rest
/// of the remote command line is a few hundred bytes of fixed text).
pub const MAX_COMMAND_BYTES: usize = 48 * 1024;
/// Time budget of one batch (the default budget of one observation).
pub const TIMEOUT_SECS: u64 = 300;
/// The highest item exit status accepted from a batch. A POSIX shell reports
/// "could not execute" as 126, "not found" as 127 and a signal as 128 + n:
/// such an item is observed again by its own command, which reports those
/// outcomes exactly.
pub const MAX_ACCEPTED_STATUS: i32 = 125;

const ITEM_COMMAND: &str = "@ITEM_COMMAND@";

/// The constant batch script. `@ITEM_COMMAND@` is replaced by the quoted
/// item command prefix (see [`script`]); nothing else is ever substituted.
///
/// The first line proves the encoder is GNU `base64 -w0` (one line, no line
/// feed at the end); any other encoder ends the batch with status 97, which
/// rejects it.
///
/// Per item: the command runs with standard input from `/dev/null`, its
/// standard output through `base64` into `o`, its standard error (followed by
/// a line feed and its exit status) through a second `base64` into `e`. Each
/// encoder's own status follows its output. The item's `O` line is written
/// only after the command and the first encoder ended, and the `E` line only
/// after the second encoder ended, so the records of one item never
/// interleave. The descriptors 3 and 4 are closed for the command itself.
const SCRIPT_TEMPLATE: &str = r#"B=/usr/bin/base64
[ "$(printf ab | "$B" -w0; printf x)" = YWI=x ] || exit 97
i=0
for a in "$@"; do
i=$((i+1))
printf 'I %d\n' "$i"
e=$( { o=$( { @ITEM_COMMAND@ "$a" </dev/null 2>&4 3>&- 4>&-; printf '\n%d' "$?" >&4; } | "$B" -w0; printf ' %d' "$?" ); printf 'O %s\n' "$o" >&3; } 4>&1 | "$B" -w0; printf ' %d' "$?" )
printf 'E %s\n' "$e"
done 3>&1
printf 'Z %d\n' "$i"
"#;

/// Why a batch response was rejected as a whole.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchError(pub String);

impl std::fmt::Display for BatchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// The script for one item command prefix. `item_command` is the complete,
/// quoted remote command text of the item request without its last argument.
pub fn script(item_command: &str) -> String {
    SCRIPT_TEMPLATE.replacen(ITEM_COMMAND, item_command, 1)
}

/// Whether `reqs` can share one batch: at least one argument each, the same
/// program, the same arguments except the last, the same working directory,
/// environment and time budget, no standard input and nothing sensitive.
pub fn same_shape(a: &ExecRequest, b: &ExecRequest) -> bool {
    !a.args.is_empty()
        && !b.args.is_empty()
        && a.program == b.program
        && a.args[..a.args.len() - 1] == b.args[..b.args.len() - 1]
        && a.cwd == b.cwd
        && a.env == b.env
        && a.timeout_secs == b.timeout_secs
        && a.stdin.is_none()
        && b.stdin.is_none()
        && !a.sensitive
        && !b.sensitive
}

/// Whether one request may be batched at all: it has a last argument, no
/// standard input, is not sensitive, and its last argument holds no NUL
/// (which no argv can carry).
pub fn batchable(req: &ExecRequest) -> bool {
    !req.args.is_empty()
        && req.stdin.is_none()
        && !req.sensitive
        && !req.args.last().is_some_and(|a| a.contains('\0'))
}

/// The request prefix of an item: its last argument removed.
pub fn prefix_of(req: &ExecRequest) -> ExecRequest {
    let mut p = req.clone();
    p.args.pop();
    p
}

/// The batch request: `/bin/sh -c <script> sinter-observe-batch <items...>`
/// with the items' working directory and environment (the remote command
/// line is built from it as for any request), no standard input.
pub fn request(item_command: &str, items: &[String]) -> ExecRequest {
    let mut req = ExecRequest::new(SHELL);
    req.args = Vec::with_capacity(items.len() + 3);
    req.args.push("-c".to_string());
    req.args.push(script(item_command));
    req.args.push(ARGV0.to_string());
    req.args.extend(items.iter().cloned());
    req.timeout_secs = TIMEOUT_SECS;
    req
}

/// Parse a batch response for `n` items. `Ok` holds one entry per item, in
/// order: `Some` is the item's reconstructed output, `None` an item that must
/// be observed again by its own command. `Err` rejects the whole batch.
pub fn parse(out: &Output, n: usize) -> Result<Vec<Option<Output>>, BatchError> {
    let bad = |why: &str| Err(BatchError(why.to_string()));
    match out.completion {
        Completion::Exited(0) => {}
        _ => return bad("the batch did not exit 0"),
    }
    if out.stdout_truncated || out.stderr_truncated {
        return bad("the batch response was truncated");
    }
    if !out.stderr.is_empty() {
        return bad("the batch wrote to standard error");
    }
    if !out.stdout.is_ascii() {
        return bad("the batch response is not ASCII");
    }
    let text = std::str::from_utf8(&out.stdout).map_err(|_| BatchError("not UTF-8".into()))?;
    let Some(body) = text.strip_suffix('\n') else {
        return bad("the batch response does not end with a line feed");
    };
    let lines: Vec<&str> = body.split('\n').collect();
    if lines.len() != 3 * n + 1 {
        return bad("the batch response has the wrong number of records");
    }
    let mut items = Vec::with_capacity(n);
    for k in 0..n {
        let index = format!("I {}", k + 1);
        if lines[3 * k] != index {
            return bad("an item record is missing, duplicated or out of order");
        }
        let stdout = encoded(lines[3 * k + 1], "O ")?;
        let tail = encoded(lines[3 * k + 2], "E ")?;
        items.push(item(stdout, tail)?);
    }
    if lines[3 * n] != format!("Z {}", n) {
        return bad("the batch end record is missing or wrong");
    }
    Ok(items)
}

/// One `O`/`E` record: `<tag><base64> <encoder status>`; the encoder must
/// have exited 0 and the base64 must be strict (empty is empty output).
fn encoded(line: &str, tag: &str) -> Result<Vec<u8>, BatchError> {
    let bad = |why: &str| BatchError(why.to_string());
    let rest = line
        .strip_prefix(tag)
        .ok_or_else(|| bad("an output record is missing or out of order"))?;
    let (data, status) = rest
        .rsplit_once(' ')
        .ok_or_else(|| bad("an output record has no encoder status"))?;
    if status != "0" {
        return Err(bad("an output encoder failed"));
    }
    if data.is_empty() {
        return Ok(Vec::new());
    }
    b64_decode(data).ok_or_else(|| bad("an output record is not strict base64"))
}

/// One item from its decoded standard output and `stderr LF status`.
fn item(stdout: Vec<u8>, tail: Vec<u8>) -> Result<Option<Output>, BatchError> {
    let bad = |why: &str| BatchError(why.to_string());
    let pos = tail
        .iter()
        .rposition(|&b| b == b'\n')
        .ok_or_else(|| bad("an item has no exit status"))?;
    let digits = &tail[pos + 1..];
    let valid = !digits.is_empty()
        && digits.len() <= 3
        && digits.iter().all(u8::is_ascii_digit)
        && (digits.len() == 1 || digits[0] != b'0');
    if !valid {
        return Err(bad("an item exit status is malformed"));
    }
    let status: i32 = std::str::from_utf8(digits)
        .ok()
        .and_then(|s| s.parse().ok())
        .filter(|s| (0..=255).contains(s))
        .ok_or_else(|| bad("an item exit status is out of range"))?;
    let stderr = tail[..pos].to_vec();
    if status > MAX_ACCEPTED_STATUS || stdout.len() >= MAX_CAPTURE || stderr.len() >= MAX_CAPTURE {
        return Ok(None);
    }
    Ok(Some(Output {
        completion: Completion::Exited(status),
        stdout,
        stderr,
        stdout_truncated: false,
        stderr_truncated: false,
    }))
}

/// Encode one item's result as the batch script would (test support and the
/// scripted target's emulation of a batch).
pub fn encode_item(index: usize, out: &Output) -> Option<String> {
    let Completion::Exited(code) = out.completion else {
        return None;
    };
    if out.stdout_truncated || out.stderr_truncated {
        return None;
    }
    let mut tail = out.stderr.clone();
    tail.push(b'\n');
    tail.extend_from_slice(code.to_string().as_bytes());
    Some(format!(
        "I {}\nO {} 0\nE {} 0\n",
        index,
        crate::targetfs::b64_encode(&out.stdout),
        crate::targetfs::b64_encode(&tail)
    ))
}

/// The scripted target's reading of a batch request: the item command prefix
/// (as words, single quotes removed) and the items. `None` for anything that
/// is not exactly a request built by [`request`].
pub fn decode_request(req: &ExecRequest) -> Option<(Vec<String>, Vec<String>)> {
    if req.program != SHELL || req.args.len() < 3 || req.args[0] != "-c" || req.args[2] != ARGV0 {
        return None;
    }
    let (head, rest) = SCRIPT_TEMPLATE.split_once(ITEM_COMMAND)?;
    let prefix = req.args[1].strip_prefix(head)?.strip_suffix(rest)?;
    Some((split_quoted(prefix)?, req.args[3..].to_vec()))
}

/// Split text made of single-quoted words joined by single spaces (exactly
/// what `shell_quote` and `build_remote_command_with` produce; the unquoted
/// words `-i` and `-C` are accepted as such).
fn split_quoted(s: &str) -> Option<Vec<String>> {
    let mut words = Vec::new();
    let b: Vec<char> = s.chars().collect();
    let mut i = 0;
    while i < b.len() {
        let mut w = String::new();
        if b[i] == '\'' {
            loop {
                i += 1;
                match b.get(i)? {
                    '\'' => {
                        // `'\''` continues the word with a quote.
                        if b.get(i + 1) == Some(&'\\')
                            && b.get(i + 2) == Some(&'\'')
                            && b.get(i + 3) == Some(&'\'')
                        {
                            w.push('\'');
                            i += 3;
                            continue;
                        }
                        i += 1;
                        break;
                    }
                    c => w.push(*c),
                }
            }
        } else {
            while i < b.len() && b[i] != ' ' {
                if !(b[i].is_ascii_alphanumeric() || b[i] == '-') {
                    return None;
                }
                w.push(b[i]);
                i += 1;
            }
        }
        words.push(w);
        match b.get(i) {
            None => break,
            Some(' ') => i += 1,
            Some(_) => return None,
        }
    }
    Some(words)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn out(code: i32, stdout: &[u8], stderr: &[u8]) -> Output {
        Output {
            completion: Completion::Exited(code),
            stdout: stdout.to_vec(),
            stderr: stderr.to_vec(),
            stdout_truncated: false,
            stderr_truncated: false,
        }
    }

    fn response(items: &[Output]) -> Output {
        let mut s = String::new();
        for (k, o) in items.iter().enumerate() {
            s.push_str(&encode_item(k + 1, o).unwrap());
        }
        s.push_str(&format!("Z {}\n", items.len()));
        out(0, s.as_bytes(), b"")
    }

    fn same(a: &Output, b: &Output) -> bool {
        a.completion == b.completion
            && a.stdout == b.stdout
            && a.stderr == b.stderr
            && a.stdout_truncated == b.stdout_truncated
            && a.stderr_truncated == b.stderr_truncated
    }

    #[test]
    fn a_well_formed_response_reconstructs_every_item_exactly() {
        let items = vec![
            out(0, b"root:x:0:0:root:/root:/bin/bash\n", b""),
            out(2, b"", b""),
            out(1, b"partial", b"warning: \x00\xff binary\n"),
            out(0, b"", b""),
            out(3, b"no trailing newline", b"err without newline"),
        ];
        let parsed = parse(&response(&items), items.len()).unwrap();
        assert_eq!(parsed.len(), items.len());
        for (p, want) in parsed.iter().zip(&items) {
            assert!(same(p.as_ref().unwrap(), want), "{:?} vs {:?}", p, want);
        }
    }

    #[test]
    fn zero_items_is_only_the_end_record() {
        assert!(parse(&out(0, b"Z 0\n", b""), 0).unwrap().is_empty());
        assert!(parse(&out(0, b"Z 1\n", b""), 0).is_err());
    }

    #[test]
    fn missing_duplicate_reordered_and_extra_records_reject_the_batch() {
        let a = encode_item(1, &out(0, b"a", b"")).unwrap();
        let b = encode_item(2, &out(0, b"b", b"")).unwrap();
        let b_as_1 = encode_item(1, &out(0, b"b", b"")).unwrap();
        let cases = [
            format!("{a}Z 2\n"),                // missing item
            format!("{a}{a}Z 2\n"),             // duplicate index
            format!("{b}{a}Z 2\n"),             // reordered
            format!("{a}{b_as_1}Z 2\n"),        // duplicate index, other data
            format!("{a}{b}"),                  // no end record
            format!("{a}{b}Z 3\n"),             // wrong count
            format!("{a}{b}Z 2\nI 3\n"),        // trailing garbage
            format!("{a}{b}Z 2"),               // no final line feed
            format!("{a}{b}Z 2\n\n"),           // extra empty line
            format!("I 1\nO YQ== 0\n{b}Z 2\n"), // E record missing
        ];
        for c in cases {
            assert!(
                parse(&out(0, c.as_bytes(), b""), 2).is_err(),
                "accepted: {c:?}"
            );
        }
        // The well-formed form of the same items is accepted.
        assert!(parse(&out(0, format!("{a}{b}Z 2\n").as_bytes(), b""), 2).is_ok());
    }

    #[test]
    fn swapped_o_and_e_records_reject_the_batch() {
        let s = "I 1\nE Cgow 0\nO  0\nZ 1\n";
        assert!(parse(&out(0, s.as_bytes(), b""), 1).is_err());
    }

    #[test]
    fn truncated_or_failed_or_noisy_batches_are_rejected() {
        let good = response(&[out(0, b"x", b"")]);
        let mut t = good.clone();
        t.stdout_truncated = true;
        assert!(parse(&t, 1).is_err());
        let mut t = good.clone();
        t.stderr_truncated = true;
        assert!(parse(&t, 1).is_err());
        let mut t = good.clone();
        t.stderr = b"sh: warning\n".to_vec();
        assert!(parse(&t, 1).is_err());
        for c in [
            Completion::Exited(97),
            Completion::Exited(1),
            Completion::Signaled(9),
            Completion::Indeterminate {
                started: true,
                reason: "timeout".into(),
            },
        ] {
            let mut t = good.clone();
            t.completion = c;
            assert!(parse(&t, 1).is_err());
        }
        // A cut-off response (a prefix of a valid one) never parses.
        let full = good.stdout.clone();
        for cut in 0..full.len() {
            let mut t = good.clone();
            t.stdout = full[..cut].to_vec();
            assert!(parse(&t, 1).is_err(), "prefix of {cut} bytes accepted");
        }
    }

    #[test]
    fn malformed_encodings_and_statuses_reject_the_batch() {
        let cases = [
            "I 1\nO YQ= 0\nE CjA= 0\nZ 1\n",      // bad base64 length
            "I 1\nO Y*== 0\nE CjA= 0\nZ 1\n",     // bad alphabet
            "I 1\nO YQ== 1\nE CjA= 0\nZ 1\n",     // encoder failed
            "I 1\nO YQ==\nE CjA= 0\nZ 1\n",       // no encoder status
            "I 1\nO YQ== 0\nE MA== 0\nZ 1\n",     // no LF before status
            "I 1\nO YQ== 0\nE Cg== 0\nZ 1\n",     // empty status
            "I 1\nO YQ== 0\nE CjAw 0\nZ 1\n",     // leading zero "00"
            "I 1\nO YQ== 0\nE CjI1Ng== 0\nZ 1\n", // 256
            "I 1\nO YQ== 0\nE CjEyMzQ= 0\nZ 1\n", // four digits
            "I 1\nO YQ== 0\nE CngK 0\nZ 1\n",     // non-digit status
            "I 01\nO YQ== 0\nE CjA= 0\nZ 1\n",    // index with leading zero
            "i 1\nO YQ== 0\nE CjA= 0\nZ 1\n",     // wrong tag
        ];
        for c in cases {
            assert!(
                parse(&out(0, c.as_bytes(), b""), 1).is_err(),
                "accepted: {c:?}"
            );
        }
        // Control: the valid form.
        let ok = parse(&out(0, b"I 1\nO YQ== 0\nE CjA= 0\nZ 1\n", b""), 1).unwrap();
        assert_eq!(ok[0].as_ref().unwrap().stdout, b"a");
    }

    #[test]
    fn non_ascii_or_non_utf8_responses_are_rejected() {
        let mut t = response(&[out(0, b"x", b"")]);
        t.stdout.insert(2, 0xff);
        assert!(parse(&t, 1).is_err());
        let mut t = response(&[out(0, b"x", b"")]);
        t.stdout.insert(2, 0xc3);
        t.stdout.insert(3, 0xa9);
        assert!(parse(&t, 1).is_err());
    }

    #[test]
    fn shell_reported_statuses_and_oversized_items_fall_back_individually() {
        let items = vec![
            out(0, b"kept", b""),
            out(126, b"", b"cannot execute\n"),
            out(127, b"", b"not found\n"),
            out(143, b"", b""),
            out(125, b"kept too", b""),
        ];
        let parsed = parse(&response(&items), items.len()).unwrap();
        assert!(parsed[0].is_some());
        assert!(parsed[1].is_none());
        assert!(parsed[2].is_none());
        assert!(parsed[3].is_none());
        assert_eq!(
            parsed[4].as_ref().unwrap().completion,
            Completion::Exited(125)
        );

        let big = vec![b'x'; MAX_CAPTURE];
        let items = vec![out(0, &big, b""), out(0, b"", &big), out(0, b"ok", b"")];
        let parsed = parse(&response(&items), 3).unwrap();
        assert!(parsed[0].is_none() && parsed[1].is_none());
        assert!(parsed[2].is_some());
    }

    #[test]
    fn the_script_only_ever_receives_items_as_positional_parameters() {
        let hostile = [
            "a b",
            "a\nb",
            "'",
            "\"",
            "$(touch /x)",
            "`id`",
            "; rm -rf /",
            "--",
            "-n",
            "*",
            "$a",
            "\\",
        ];
        let items: Vec<String> = hostile.iter().map(|s| s.to_string()).collect();
        let req = request(
            "'/usr/bin/env' -i -C '/' '/usr/bin/getent' 'passwd'",
            &items,
        );
        // The script text is the constant with only the item command inside;
        // no item appears in it.
        let s = &req.args[1];
        for h in &hostile[..] {
            if h.len() > 2 {
                assert!(!s.contains(h), "item {h:?} interpolated into the script");
            }
        }
        assert_eq!(&req.args[3..], &items[..]);
        let (prefix, got) = decode_request(&req).unwrap();
        assert_eq!(
            prefix,
            ["/usr/bin/env", "-i", "-C", "/", "/usr/bin/getent", "passwd"]
        );
        assert_eq!(got, items);
        // The script refers to the item only as "$a".
        assert_eq!(s.matches("\"$a\"").count(), 1);
    }

    #[test]
    fn requests_of_different_shape_never_share_a_batch() {
        let mk = |p: &str, a: &[&str]| {
            let mut r = ExecRequest::new(p);
            r.args = a.iter().map(|s| s.to_string()).collect();
            r
        };
        let a = mk("/usr/bin/getent", &["-s", "files", "passwd", "x"]);
        assert!(same_shape(
            &a,
            &mk("/usr/bin/getent", &["-s", "files", "passwd", "y"])
        ));
        assert!(!same_shape(
            &a,
            &mk("/usr/bin/getent", &["-s", "files", "group", "y"])
        ));
        assert!(!same_shape(
            &a,
            &mk("/usr/bin/rpm", &["-s", "files", "passwd", "y"])
        ));
        let mut s = mk("/usr/bin/getent", &["-s", "files", "passwd", "y"]);
        s.sensitive = true;
        assert!(!same_shape(&a, &s) && !batchable(&s));
        let mut e = mk("/usr/bin/getent", &["-s", "files", "passwd", "y"]);
        e.env.insert("X".into(), "1".into());
        assert!(!same_shape(&a, &e));
        let mut i = mk("/usr/bin/getent", &["-s", "files", "passwd", "y"]);
        i.stdin = Some(b"x".to_vec());
        assert!(!same_shape(&a, &i) && !batchable(&i));
        assert!(!batchable(&mk("/usr/bin/true", &[])));
        assert!(!batchable(&mk("/usr/bin/stat", &["a\0b"])));
    }

    #[test]
    fn quoted_word_splitting_round_trips_shell_quote() {
        for w in [
            "plain",
            "with space",
            "it's",
            "''",
            "a'b'c",
            "$(x)",
            "\n",
            "-i",
        ] {
            let q = crate::executor::shell_quote(w);
            assert_eq!(split_quoted(&q).unwrap(), [w.to_string()]);
        }
        assert!(split_quoted("unquoted;word").is_none());
        assert!(split_quoted("'open").is_none());
    }
}
