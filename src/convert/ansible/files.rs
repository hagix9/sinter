//! File mappings of v1.22.0 Phase 2-B (design §5.2, §5.11–§5.13): `copy src`
//! and `validate`, `lineinfile` and `blockinfile` → `file_merge`, and an
//! `ini_file` option outside any section → `file_merge` `key_value`; and
//! (§5.18) the content rule `package-trust` on every converted writer of a
//! DNF/YUM, RPM or APT trust configuration file.
//!
//! Every mapping here is argument by argument; a form whose meaning Sinter
//! cannot reproduce exactly is unconverted with a reason, never approximated.

use std::path::{Component, Path, PathBuf};

use super::*;
use crate::pkgtrust;

// ---------------------------------------------------------------------------
// copy src (design §5.2)
// ---------------------------------------------------------------------------

/// Resolve a `copy` or `template` `src` the way Ansible resolves it for a
/// task of a playbook (`files/<src>`, for a template `templates/<src>`,
/// beside the playbook, then `<src>` in the playbook's directory; an absolute
/// path as written) and return the `source` text for the recipe and the file: relative to the recipe's directory, or the
/// absolute path as written. Only the found file is looked at: its kind
/// (without following a final symbolic link) and whether it starts with an
/// Ansible Vault header, which Ansible would decrypt and Sinter would copy
/// as it is. Its content never reaches the recipe or the report.
pub(super) fn copy_source(
    dir: &str,
    src: &str,
    ctl: Option<&Controller>,
    out: &mut Out,
) -> Option<(String, PathBuf)> {
    if src.is_empty() {
        out.bad_value("src");
        return None;
    }
    if src.ends_with('/') {
        out.reasons.push(uncv(
            "copy_src_directory",
            Some("src ends with /: Ansible copies the directory's contents"),
        ));
        return None;
    }
    if src.starts_with('~') {
        out.reasons.push(uncv(
            "copy_src_path",
            Some("a src starting with ~ is expanded by Ansible"),
        ));
        return None;
    }
    let p = Path::new(src);
    // Path::components would hide `.` parts and doubled slashes: check the
    // text itself.
    let parts = src.strip_prefix('/').unwrap_or(src);
    let plain = parts
        .split('/')
        .all(|c| !c.is_empty() && c != "." && c != "..")
        && src
            .chars()
            .all(|c| !c.is_control() && c != '{' && c != '}' && c != '\\');
    if !plain {
        out.reasons.push(uncv(
            "copy_src_path",
            Some("src must be a plain path without ., .., //, braces, backslashes or control characters"),
        ));
        return None;
    }
    let absolute = p.is_absolute();
    let ctl = match ctl {
        Some(c) => c,
        None => {
            out.reasons.push(uncv(
                "copy_src_not_resolved",
                Some("the controller file was not looked up"),
            ));
            return None;
        }
    };
    let candidates: Vec<PathBuf> = if absolute {
        vec![p.to_path_buf()]
    } else {
        let mut v = Vec::new();
        // Ansible does not add files/ again when src already starts with it.
        if src.split('/').next() != Some(dir) {
            v.push(ctl.playbook_dir.join(dir).join(p));
        }
        v.push(ctl.playbook_dir.join(p));
        v
    };
    let mut found = None;
    for c in candidates {
        match std::fs::symlink_metadata(&c) {
            Ok(m) => {
                found = Some((c, m));
                break;
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::NotFound
                    || e.raw_os_error() == Some(libc::ENOTDIR) => {}
            Err(_) => {
                out.reasons.push(uncv(
                    "copy_src_unreadable",
                    Some("a candidate path of src could not be examined"),
                ));
                return None;
            }
        }
    }
    let (file, meta) = match found {
        Some(f) => f,
        None => {
            out.reasons.push(uncv(
                "copy_src_not_found",
                Some(if dir == "files" {
                    "no file at files/<src> or <src> beside the playbook"
                } else {
                    "no file at templates/<src> or <src> beside the playbook"
                }),
            ));
            return None;
        }
    };
    let ft = meta.file_type();
    if ft.is_symlink() {
        out.reasons.push(uncv(
            "copy_src_symlink",
            Some("the file src names is a symbolic link"),
        ));
        return None;
    }
    if ft.is_dir() {
        out.reasons.push(uncv(
            "copy_src_directory",
            Some("src names a directory: Ansible copies it recursively"),
        ));
        return None;
    }
    if !ft.is_file() {
        out.reasons.push(uncv(
            "copy_src_not_regular",
            Some("src names neither a regular file nor a directory"),
        ));
        return None;
    }
    match starts_with_vault_header(&file) {
        Ok(false) => {}
        Ok(true) => {
            out.reasons.push(uncv(
                "copy_src_vault",
                Some("the file is Ansible Vault encrypted: Ansible decrypts it, Sinter would copy it as it is; use content: { secret: … }"),
            ));
            return None;
        }
        Err(()) => {
            out.reasons.push(uncv(
                "copy_src_unreadable",
                Some("the file src names could not be read"),
            ));
            return None;
        }
    }
    let text = if absolute {
        Some(src.to_string())
    } else {
        relative_to(&ctl.recipe_dir, &file)
    };
    match text {
        Some(t)
            if t.chars()
                .all(|c| !c.is_control() && c != '{' && c != '}' && c != '\\') =>
        {
            Some((t, file))
        }
        _ => {
            out.reasons.push(uncv(
                "copy_src_path",
                Some("the file cannot be named relative to the recipe's directory"),
            ));
            None
        }
    }
}

/// Largest template read, in bytes.
const MAX_TEMPLATE: u64 = 256 * 1024;

/// The body of a `template` task that needs no Jinja2 (design §5.19): the
/// template file itself as `source` when it holds no Jinja2, or its text as
/// `content` when every expression is a literal reference (§4.3.1). Anything
/// else is unconverted and the reason names what the template uses.
pub(super) fn template_body(
    src: &str,
    ctx: &mut Ctx,
    out: &mut Out,
) -> Option<(&'static str, String)> {
    let (source, file) = copy_source("templates", src, ctx.ctl, out)?;
    let mut why = String::new();
    let body = static_template(&file, &source, ctx, out, &mut why);
    if body.is_none() {
        out.reasons.push(uncv("template_not_converted", Some(&why)));
    }
    body
}

fn static_template(
    file: &Path,
    source: &str,
    ctx: &mut Ctx,
    out: &mut Out,
    why: &mut String,
) -> Option<(&'static str, String)> {
    let mut fail = |detail: &str| {
        *why = detail.to_string();
        None
    };
    let text = match read_template(file) {
        Ok(t) => t,
        Err(why) => return fail(why),
    };
    if text.contains('\r') {
        return fail("the template has carriage returns, which Ansible rewrites");
    }
    if text.starts_with("#jinja2:") {
        return fail("the template sets Jinja2 options in its first line");
    }
    if !has_jinja(&text) {
        out.note("copy_src_resolved");
        out.note("template_static");
        return Some(("source", source.to_string()));
    }
    match ctx.scope.render(&text) {
        Ok(t) if crate::discover::classify_content(t.as_bytes()).is_err() => fail(
            "the text could hold a secret or is not plain text, so it was not copied into the recipe",
        ),
        Ok(t) => {
            out.note("template_rendered");
            if ctx.scope.used_play_var {
                out.note("play_vars_resolved");
            }
            Some(("content", t))
        }
        Err(why) => fail(&why),
    }
}

/// The text of a template file; a final symbolic link is not followed.
fn read_template(p: &Path) -> std::result::Result<String, &'static str> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    const UNREADABLE: &str = "the template could not be read";
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(p)
        .map_err(|_| UNREADABLE)?;
    if !f.metadata().map_err(|_| UNREADABLE)?.file_type().is_file() {
        return Err(UNREADABLE);
    }
    let mut buf = Vec::new();
    f.take(MAX_TEMPLATE + 1)
        .read_to_end(&mut buf)
        .map_err(|_| UNREADABLE)?;
    if buf.len() as u64 > MAX_TEMPLATE {
        return Err("the template is larger than 256 KiB");
    }
    String::from_utf8(buf).map_err(|_| "the template is not UTF-8")
}

/// Whether a regular file starts with Ansible Vault's header. A final
/// symbolic link is not followed.
fn starts_with_vault_header(p: &Path) -> std::result::Result<bool, ()> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    const HEADER: &[u8] = b"$ANSIBLE_VAULT";
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(p)
        .map_err(|_| ())?;
    if !f.metadata().map_err(|_| ())?.file_type().is_file() {
        return Err(());
    }
    let mut buf = Vec::with_capacity(HEADER.len());
    f.take(HEADER.len() as u64)
        .read_to_end(&mut buf)
        .map_err(|_| ())?;
    Ok(buf == HEADER)
}

/// `to` (absolute, made of normal components) relative to the directory
/// `from` (absolute, canonical), as UTF-8 text with `/`.
fn relative_to(from: &Path, to: &Path) -> Option<String> {
    let a: Vec<Component> = from.components().collect();
    let b: Vec<Component> = to.components().collect();
    if !a
        .iter()
        .chain(b.iter())
        .all(|c| matches!(c, Component::Normal(_) | Component::RootDir))
    {
        return None;
    }
    let common = a.iter().zip(b.iter()).take_while(|(x, y)| x == y).count();
    if common == 0 {
        return None;
    }
    let mut parts: Vec<String> = Vec::new();
    for _ in common..a.len() {
        parts.push("..".to_string());
    }
    for c in &b[common..] {
        parts.push(c.as_os_str().to_str()?.to_string());
    }
    if parts.is_empty() {
        return None;
    }
    Some(parts.join("/"))
}

// ---------------------------------------------------------------------------
// validate (design §5.2, §5.11)
// ---------------------------------------------------------------------------

/// Convert Ansible's `validate` command (`<program> <args> %s`, split like a
/// shell word list but run without a shell) into Sinter's
/// `validate: { program, args }`. Accepted only when every word is plain
/// (`[A-Za-z0-9_./=:,@+-]`), the program is an absolute path and `%s` is
/// the last word and appears nowhere else: Sinter then appends its staged
/// file as the last argument, as Ansible does. Anything else is unconverted;
/// the check is never dropped.
pub(super) fn convert_validate(n: &Node, out: &mut Out) -> Option<V> {
    let text = match as_str(n) {
        Some(t) => t,
        None => {
            out.bad_value("validate");
            return None;
        }
    };
    let words: Vec<&str> = text.split(' ').filter(|w| !w.is_empty()).collect();
    let plain = |w: &str| {
        !w.is_empty()
            && w.bytes().all(|b| {
                b.is_ascii_alphanumeric()
                    || matches!(
                        b,
                        b'_' | b'.' | b'/' | b'=' | b':' | b',' | b'@' | b'+' | b'-'
                    )
            })
    };
    let (last, init) = match words.split_last() {
        Some(x) => x,
        None => {
            out.bad_value("validate");
            return None;
        }
    };
    let bare = |w: &str| plain(&w.replace("%s", "x"));
    if text.contains(['\t', '\n']) || !words.iter().all(|w| bare(w)) {
        out.reasons.push(uncv(
            "validate_syntax",
            Some("validate must be plain words separated by spaces (no quotes, escapes, tabs or shell characters)"),
        ));
        return None;
    }
    if *last != "%s" || init.iter().any(|w| w.contains('%')) {
        out.reasons.push(uncv(
            "validate_placeholder",
            Some("%s must be the last word of validate and appear once"),
        ));
        return None;
    }
    if init.is_empty() {
        out.reasons
            .push(uncv("validate_syntax", Some("validate names no program")));
        return None;
    }
    let program = init[0];
    if !program.starts_with('/') {
        out.reasons.push(uncv(
            "validate_program_not_absolute",
            Some("Ansible looks the program up in PATH; Sinter needs an absolute path"),
        ));
        return None;
    }
    out.note("validate_converted");
    let mut m = vec![("program", V::S(program.to_string()))];
    if init.len() > 1 {
        m.push((
            "args",
            V::L(init[1..].iter().map(|w| V::S(w.to_string())).collect()),
        ));
    }
    Some(V::M(m))
}

// ---------------------------------------------------------------------------
// lineinfile / blockinfile → file_merge (design §5.11, §5.12)
// ---------------------------------------------------------------------------

/// How a key-matching regexp separates the key from the value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Sep {
    Equals,
    Colon,
    Space,
}

/// A `regexp` that matches exactly the lines Sinter's `key_value` takes for
/// one key: `^KEY\s*=`, `^KEY[ \t]*=` (and `:` for both), or `^KEY\s` /
/// `^KEY\s+` for a space separator. `KEY` is `[A-Za-z0-9_-]` with `\.` for a
/// dot. `^KEY=` and `^KEY ` name fewer lines than Sinter takes for the key
/// (they miss `KEY = v`): the third value is `false`. Anything else (a bare
/// `^KEY`, which also matches longer keys; `^#?KEY`, which matches comments;
/// any other regular expression) is `None`.
fn key_regexp(r: &str) -> Option<(String, Sep, bool)> {
    let body = r.strip_prefix('^')?;
    let forms: [(&str, Sep, bool); 8] = [
        ("\\s*=", Sep::Equals, true),
        ("[ \\t]*=", Sep::Equals, true),
        ("\\s*:", Sep::Colon, true),
        ("[ \\t]*:", Sep::Colon, true),
        ("\\s+", Sep::Space, true),
        ("\\s", Sep::Space, true),
        ("=", Sep::Equals, false),
        (" ", Sep::Space, false),
    ];
    let (key_re, sep, exact) = forms
        .iter()
        .find_map(|(suffix, sep, exact)| body.strip_suffix(suffix).map(|k| (k, *sep, *exact)))?;
    let mut key = String::new();
    let mut chars = key_re.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.next() {
                Some('.') => key.push('.'),
                _ => return None,
            },
            c if c.is_ascii_alphanumeric() || c == '_' || c == '-' => key.push(c),
            _ => return None,
        }
    }
    if key.is_empty() || key.len() > 128 {
        return None;
    }
    Some((key, sep, exact))
}

/// Split `line` into Sinter's separator and value for `key` and `sep`.
fn key_line(line: &str, key: &str, sep: Sep) -> Option<(&'static str, String)> {
    let rest = line.strip_prefix(key)?;
    let candidates: &[&'static str] = match sep {
        Sep::Equals => &[" = ", "="],
        Sep::Colon => &[": ", ":"],
        Sep::Space => &[" "],
    };
    let (s, value) = candidates
        .iter()
        .find_map(|s| rest.strip_prefix(s).map(|v| (*s, v)))?;
    let blank = |c: char| c == ' ' || c == '\t';
    if value.starts_with(blank)
        || value.ends_with(blank)
        || value.contains(['\n', '\r'])
        || (sep == Sep::Space && (value.is_empty() || value.starts_with(['=', ':'])))
    {
        return None;
    }
    Some((s, value.to_string()))
}

fn canonical_sep(sep: Sep) -> &'static str {
    match sep {
        Sep::Equals => "=",
        Sep::Colon => ":",
        Sep::Space => " ",
    }
}

/// A line `file_merge` can manage: one line, not empty or only blanks.
fn plain_line(s: &str) -> bool {
    !s.contains(['\n', '\r', '\0']) && !s.trim_matches([' ', '\t']).is_empty()
}

/// The arguments every `file_merge` mapping shares: path, create, owner,
/// group, mode, backup, validate. Returns (path, create, metadata, validate).
struct Common {
    path: Option<String>,
    create: bool,
    meta: Vec<(&'static str, V)>,
    validate: Option<V>,
}

fn common(a: &Args, out: &mut Out) -> Common {
    let path = abs_path(
        a.alias(&["path", "dest", "destfile", "name"], out),
        "path",
        out,
    );
    let create = opt_bool(a, "create", out).unwrap_or(false);
    if opt_bool(a, "backup", out) == Some(true) {
        out.reasons
            .push(part("backup_not_converted", Some(BACKUP_DETAIL)));
    }
    let validate = a.get("validate").and_then(|n| convert_validate(n, out));
    let mut meta = Vec::new();
    metadata(a, &mut meta, out);
    Common {
        path,
        create,
        meta,
        validate,
    }
}

/// Only `insertafter: EOF` (Ansible's default) places a new part where
/// Sinter does: at the end of the file.
fn insert_position(a: &Args, out: &mut Out) {
    if let Some(n) = a.get("insertafter") {
        if as_str(n).as_deref() != Some("EOF") {
            out.reasons.push(uncv(
                "insert_position_not_supported",
                Some("insertafter: Sinter appends a new part at the end of the file"),
            ));
        }
    }
    if a.get("insertbefore").is_some() {
        out.reasons.push(uncv(
            "insert_position_not_supported",
            Some("insertbefore: Sinter appends a new part at the end of the file"),
        ));
    }
}

fn merge_res(
    path: String,
    edit: Vec<(&'static str, V)>,
    identity: String,
    absent: bool,
    c: Common,
    out: &mut Out,
) {
    let mut with = vec![("path", V::S(path.clone()))];
    with.extend(edit);
    if absent {
        with.push(("state", V::S("absent".into())));
    } else {
        with.push(("create", V::B(c.create)));
        if c.create {
            out.note("parents_not_created");
            if !c.meta.iter().any(|(k, _)| *k == "mode") {
                out.note("new_file_mode_default");
            }
        }
    }
    with.extend(c.meta);
    if let Some(v) = c.validate {
        with.push(("validate", v));
    }
    out.note("file_merge_strict_reader");
    out.res.push(Res {
        id: String::new(),
        ty: "file_merge",
        with,
        notify: Vec::new(),
        depends_on: Vec::new(),
        sensitive: false,
        claim: format!("file_merge:{}\n{}", path, identity),
        slug: path,
        implied: false,
        when: None,
    });
}

pub(super) fn m_lineinfile(a: &Args, out: &mut Out) {
    a.only(
        &[
            "path",
            "dest",
            "destfile",
            "name",
            "line",
            "value",
            "regexp",
            "regex",
            "state",
            "create",
            "owner",
            "group",
            "mode",
            "backup",
            "validate",
            "insertafter",
            "insertbefore",
            "firstmatch",
            "backrefs",
            "search_string",
        ],
        out,
    );
    let state = present_absent(a, out);
    let line = match a.alias(&["line", "value"], out) {
        None => None,
        Some(n) => match as_str(n) {
            Some(s) => Some(s),
            None => {
                out.bad_value("line");
                None
            }
        },
    };
    let regexp = match a.alias(&["regexp", "regex"], out) {
        None => None,
        Some(n) => match as_str(n) {
            Some(s) => Some(s),
            None => {
                out.bad_value("regexp");
                None
            }
        },
    };
    if a.get("search_string").is_some() {
        out.reasons.push(uncv(
            "lineinfile_search_string",
            Some("search_string matches a substring anywhere in a line"),
        ));
    }
    if opt_bool(a, "backrefs", out) == Some(true) {
        out.reasons.push(uncv(
            "lineinfile_backrefs",
            Some("backrefs rewrites the matched line with regexp groups"),
        ));
    }
    // firstmatch only chooses among several matches; Sinter refuses a file
    // that sets the key more than once.
    let _ = opt_bool(a, "firstmatch", out);
    insert_position(a, out);
    let c = common(a, out);
    let absent = state == Some("absent");
    let edit = match (&regexp, &line) {
        (None, None) => {
            out.missing("line");
            None
        }
        (None, Some(l)) => {
            if !plain_line(l) {
                out.bad_value("line");
                None
            } else {
                out.note("lineinfile_line_eol");
                Some((
                    vec![("merge", V::S("line".into())), ("line", V::S(l.clone()))],
                    format!("line:{}", l),
                ))
            }
        }
        (Some(r), l) => match key_regexp(r) {
            None => {
                out.reasons.push(uncv(
                    "lineinfile_regexp_unsupported",
                    Some("only ^KEY= , ^KEY\\s*= (or [ \\t]*, : ) and ^KEY\\s / ^KEY\\s+ name the lines of one key"),
                ));
                None
            }
            Some((_, _, false)) if absent => {
                out.reasons.push(uncv(
                    "lineinfile_regexp_unsupported",
                    Some("Sinter would also remove KEY lines with other blanks, which the regexp does not match"),
                ));
                None
            }
            Some((key, sep, exact)) => {
                if !exact {
                    out.reasons.push(part(
                        "lineinfile_key_match_wider",
                        Some("the regexp misses KEY lines with other blanks before the separator, and Ansible then adds a second line; Sinter takes them for the same key and changes that line"),
                    ));
                }
                let kv = if absent {
                    // Ansible removes every line the regexp matches; line
                    // is not used.
                    Some((canonical_sep(sep), None))
                } else {
                    match l {
                        None => {
                            out.missing("line");
                            None
                        }
                        Some(l) => match key_line(l, &key, sep) {
                            Some((s, v)) => Some((s, Some(v))),
                            None => {
                                out.reasons.push(uncv(
                                    "lineinfile_line_not_key_value",
                                    Some("line must be KEY, one separator of the regexp's kind and a value without surrounding blanks"),
                                ));
                                None
                            }
                        },
                    }
                };
                kv.map(|(s, v)| {
                    out.note("lineinfile_key_value");
                    let mut e = vec![
                        ("merge", V::S("key_value".into())),
                        ("key", V::S(key.clone())),
                    ];
                    if let Some(v) = v {
                        e.push(("value", V::S(v)));
                    }
                    e.push(("separator", V::S(s.to_string())));
                    (e, format!("key:{}", key))
                })
            }
        },
    };
    let (path, (edit, identity)) = match (c.path.clone(), edit) {
        (Some(p), Some(e)) => (p, e),
        _ => return,
    };
    if out.failed() || state.is_none() {
        return;
    }
    merge_res(path, edit, identity, absent, c, out);
}

/// Python's `str.splitlines` also breaks at these; Sinter splits at `\n`
/// only, so a block holding one would have other lines.
fn python_line_break(c: char) -> bool {
    matches!(
        c,
        '\r' | '\u{b}'
            | '\u{c}'
            | '\u{1c}'
            | '\u{1d}'
            | '\u{1e}'
            | '\u{85}'
            | '\u{2028}'
            | '\u{2029}'
    )
}

/// Ansible's `blockinfile` marker when the task gives none.
const ANSIBLE_DEFAULT_MARKER: &str = "# {mark} ANSIBLE MANAGED BLOCK";

pub(super) fn m_blockinfile(a: &Args, out: &mut Out) {
    a.only(
        &[
            "path",
            "dest",
            "destfile",
            "name",
            "block",
            "content",
            "marker",
            "marker_begin",
            "marker_end",
            "state",
            "create",
            "owner",
            "group",
            "mode",
            "backup",
            "validate",
            "insertafter",
            "insertbefore",
            "append_newline",
            "prepend_newline",
        ],
        out,
    );
    let state = present_absent(a, out);
    let block = match a.alias(&["block", "content"], out) {
        None => String::new(),
        Some(n) => match as_str(n) {
            Some(s) if !s.contains(python_line_break) && !s.contains('\0') => s,
            _ => {
                out.bad_value("block");
                String::new()
            }
        },
    };
    let marker = match a.get("marker") {
        None => ANSIBLE_DEFAULT_MARKER.to_string(),
        Some(n) => match as_str(n) {
            Some(s) if s.matches("{mark}").count() == 1 && plain_line(&s) => s,
            _ => {
                out.bad_value("marker");
                String::new()
            }
        },
    };
    for (k, want) in [("marker_begin", "BEGIN"), ("marker_end", "END")] {
        if let Some(n) = a.get(k) {
            if as_str(n).as_deref() != Some(want) {
                out.reasons.push(uncv(
                    "block_marker_differs",
                    Some(&format!("{} other than {}", k, want)),
                ));
            }
        }
    }
    for k in ["append_newline", "prepend_newline"] {
        if opt_bool(a, k, out) == Some(true) {
            out.reasons.push(uncv("unsupported_value", Some(k)));
        }
    }
    insert_position(a, out);
    let c = common(a, out);
    // An empty block removes the block (Ansible's documented rule).
    let absent = state == Some("absent") || block.is_empty();
    // Sinter's marker lines are `<prefix> BEGIN SINTER MANAGED BLOCK <name>`:
    // an Ansible marker of exactly that form converts with the same lines.
    let exact = crate::filemerge::COMMENT_PREFIXES.iter().find_map(|p| {
        marker
            .strip_prefix(&format!("{} {{mark}} SINTER MANAGED BLOCK ", p))
            .filter(|n| crate::filemerge::valid_marker(n))
            .map(|n| (*p, n.to_string()))
    });
    let (prefix, name) = match exact {
        Some(x) => x,
        None => {
            if absent {
                out.reasons.push(uncv(
                    "block_marker_differs",
                    Some("Sinter removes only a block with its own marker lines; the block Ansible wrote would stay"),
                ));
            } else {
                // Owner decision OD-P2B-3: partial, with the relation to the
                // block Ansible already wrote stated in the detail. The
                // detail names no argument value (design §6.2): the block
                // name is in the resource's marker field only.
                let theirs = if marker == ANSIBLE_DEFAULT_MARKER {
                    "with Ansible's default marker lines (# BEGIN/END ANSIBLE MANAGED BLOCK)"
                } else {
                    "with the task's marker lines"
                };
                out.reasons.push(part(
                    "block_marker_differs",
                    Some(&format!(
                        "Sinter adds its own marked block (BEGIN/END SINTER MANAGED BLOCK lines with the resource's marker name); a block Ansible already wrote {} is left in the file, and Sinter neither manages nor removes it: the administrator must remove it, or migrate it to Sinter's marker lines, before the first apply",
                        theirs
                    )),
                ));
            }
            derived_marker(&marker)
        }
    };
    let path = match c.path.clone() {
        Some(p) => p,
        None => return,
    };
    if out.failed() || state.is_none() || marker.is_empty() {
        return;
    }
    let mut edit = vec![
        ("merge", V::S("block".into())),
        ("marker", V::S(name.clone())),
    ];
    if !absent {
        edit.push(("content", V::S(block)));
    }
    if prefix != "#" {
        edit.push(("comment_prefix", V::S(prefix.to_string())));
    }
    merge_res(path, edit, format!("block:{}", name), absent, c, out);
}

/// A Sinter block name and comment prefix made from an Ansible marker that
/// does not have Sinter's form: the prefix when the marker starts with one
/// Sinter knows (else `#`), and the remaining words as `[A-Za-z0-9_.-]`.
fn derived_marker(marker: &str) -> (&'static str, String) {
    let mut text = marker.replace("{mark}", " ");
    let mut prefix = "#";
    for p in crate::filemerge::COMMENT_PREFIXES {
        if let Some(rest) = text.strip_prefix(p) {
            prefix = p;
            text = rest.to_string();
            break;
        }
    }
    let mut name = String::new();
    for ch in text.trim().chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '.') {
            name.push(ch);
        } else if !name.ends_with('-') && !name.is_empty() {
            name.push('-');
        }
        if name.len() >= 64 {
            break;
        }
    }
    let name = name.trim_end_matches('-').to_string();
    (
        prefix,
        if name.is_empty() {
            "ansible-block".to_string()
        } else {
            name
        },
    )
}

// ---------------------------------------------------------------------------
// ini_file without a section (design §5.8)
// ---------------------------------------------------------------------------

/// An `ini_file` option outside any section (`section` omitted or null):
/// a `file_merge` `key_value` setting of a file without sections. The
/// arguments were already checked against the `ini_file` list.
pub(super) fn ini_sectionless(a: &Args, out: &mut Out) {
    let path = abs_path(a.alias(&["path", "dest"], out), "path", out);
    let state = present_absent(a, out);
    let option = match a.get("option") {
        None => {
            out.missing("option");
            None
        }
        Some(n) => match as_str(n) {
            Some(s) => Some(s),
            None => {
                out.bad_value("option");
                None
            }
        },
    };
    let value = match a.get("value") {
        None => None,
        Some(n) => match as_text_or_int(n) {
            Some(V::I(i)) => Some(i.to_string()),
            Some(V::S(s)) => Some(s),
            _ => {
                out.bad_value("value");
                None
            }
        },
    };
    let create = opt_bool(a, "create", out).unwrap_or(true);
    let tight = opt_bool(a, "no_extra_spaces", out).unwrap_or(false);
    for k in ["exclusive", "modify_inactive_option"] {
        if a.get(k).is_some() {
            opt_bool(a, k, out);
        }
    }
    out.note("ini_formatting");
    if opt_bool(a, "backup", out) == Some(true) {
        out.reasons
            .push(part("backup_not_converted", Some(BACKUP_DETAIL)));
    }
    let mut meta = Vec::new();
    metadata(a, &mut meta, out);
    let absent = match (state, a.get("value").is_some()) {
        (Some("present"), false) => {
            out.missing("value");
            return;
        }
        (Some("present"), true) => false,
        (Some("absent"), false) => true,
        (Some("absent"), true) => {
            out.reasons.push(uncv("ini_absent_with_value", None));
            return;
        }
        _ => return,
    };
    let (path, key) = match (path, option) {
        (Some(p), Some(o)) => (p, o),
        _ => return,
    };
    if out.failed() || (!absent && value.is_none()) {
        return;
    }
    out.note("ini_sectionless");
    let mut edit = vec![
        ("merge", V::S("key_value".into())),
        ("key", V::S(key.clone())),
    ];
    if let Some(v) = value.filter(|_| !absent) {
        edit.push(("value", V::S(v)));
    }
    edit.push((
        "separator",
        V::S(if tight { "=" } else { " = " }.to_string()),
    ));
    let c = Common {
        path: None,
        create,
        meta,
        validate: None,
    };
    merge_res(path, edit, format!("key:{}", key), absent, c, out);
}

// ---------------------------------------------------------------------------
// package-trust (design §5.18, safe-system-config-edit §3)
// ---------------------------------------------------------------------------

pub(super) const TRUST_DETAIL: &str = "Sinter's plan refuses this change (rule package-trust) unless the administrator declares accept_risk: [package-trust] on the resource and runs plan and apply with --accept-risk package-trust; the converter never declares an allowance";

fn with_value<'a>(r: &'a Res, key: &str) -> Option<&'a V> {
    r.with.iter().find(|(k, _)| *k == key).map(|(_, v)| v)
}

fn with_str<'a>(r: &'a Res, key: &str) -> Option<&'a str> {
    match with_value(r, key) {
        Some(V::S(s)) => Some(s),
        _ => None,
    }
}

fn map_str<'a>(m: &'a [(&'static str, V)], key: &str) -> Option<&'a str> {
    m.iter().find_map(|(k, v)| match v {
        V::S(s) if *k == key => Some(s.as_str()),
        _ => None,
    })
}

/// The before- and after-content pairs of the change `r` declares that the
/// converter knows: a whole file's `content`, an INI setting, a
/// `file_merge` key, line or block. A section the edit lands in is not known
/// for a line or block of a DNF INI file, so it is put under a placeholder
/// section: what decides is the key and its value. A removed key or line
/// is compared with the same text before it (a DNF trust key that is true
/// and then gone is a finding of its own). What the converter cannot see
/// (a `source` file, a removed block) is left to Sinter's plan.
fn trust_changes(r: &Res, format: pkgtrust::Format) -> Vec<(Option<String>, String)> {
    let head = if format == pkgtrust::Format::DnfIni {
        "[converted]\n"
    } else {
        ""
    };
    let absent = with_str(r, "state") == Some("absent");
    let mut out = Vec::new();
    match r.ty {
        "file" => {
            if let Some(c) = with_str(r, "content") {
                out.push((None, c.to_string()));
            }
        }
        "ini_file" => {
            if let Some(V::L(settings)) = with_value(r, "settings") {
                for s in settings {
                    let V::M(m) = s else { continue };
                    let (Some(sec), Some(key)) = (map_str(m, "section"), map_str(m, "key")) else {
                        continue;
                    };
                    let after_head = format!("[{}]\n", sec);
                    match map_str(m, "value") {
                        Some(v) => out.push((None, format!("{}{} = {}\n", after_head, key, v))),
                        None => {
                            out.push((Some(format!("{}{} = 1\n", after_head, key)), after_head))
                        }
                    }
                }
            }
        }
        "file_merge" => {
            let line = match with_str(r, "merge") {
                Some("key_value") => with_str(r, "key").map(|k| {
                    let sep = with_str(r, "separator").unwrap_or("=");
                    format!("{}{}{}", k, sep, with_str(r, "value").unwrap_or("1"))
                }),
                Some("line") => with_str(r, "line").map(str::to_string),
                Some("block") if !absent => with_str(r, "content").map(str::to_string),
                _ => None,
            };
            if let Some(l) = line {
                let text = format!("{}{}\n", head, l.trim_end_matches('\n'));
                if absent {
                    out.push((Some(text), head.to_string()));
                } else {
                    out.push((None, text));
                }
            }
        }
        _ => {}
    }
    out
}

/// The content rule `package-trust` on the resources of one task: a
/// declared change that would weaken package signature or TLS checking
/// makes the task unconverted (`package_trust_allowance_required`); any
/// other writer of such a file gets the note `package_trust_rule`. The
/// converter never declares `accept_risk`: an allowance is the
/// administrator's decision (DESIGN §1.6). The findings come from Sinter's
/// own rule ([`pkgtrust::new_findings`]), so both read the file alike.
pub(super) fn package_trust(out: &mut Out) {
    let mut whats: Vec<String> = Vec::new();
    let mut touched = false;
    for r in &out.res {
        if !matches!(r.ty, "file" | "ini_file" | "file_merge") {
            continue;
        }
        let Some(format) = with_str(r, "path").and_then(pkgtrust::format_of) else {
            continue;
        };
        touched = true;
        for (before, after) in trust_changes(r, format) {
            for f in pkgtrust::new_findings(
                format,
                before.as_deref().map(str::as_bytes),
                after.as_bytes(),
            ) {
                if !whats.contains(&f.what) {
                    whats.push(f.what);
                }
            }
        }
    }
    if !whats.is_empty() {
        out.reasons.push(uncv(
            "package_trust_allowance_required",
            Some(&format!("{}. {}", whats.join("; "), TRUST_DETAIL)),
        ));
    } else if touched {
        out.note("package_trust_rule");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_regexps_are_recognised_exactly() {
        assert_eq!(
            key_regexp("^SELINUX\\s*="),
            Some(("SELINUX".into(), Sep::Equals, true))
        );
        assert_eq!(
            key_regexp("^SELINUX="),
            Some(("SELINUX".into(), Sep::Equals, false))
        );
        assert_eq!(
            key_regexp("^Listen "),
            Some(("Listen".into(), Sep::Space, false))
        );
        assert_eq!(
            key_regexp("^net\\.ipv4\\.ip_forward[ \\t]*="),
            Some(("net.ipv4.ip_forward".into(), Sep::Equals, true))
        );
        assert_eq!(
            key_regexp("^PermitRootLogin\\s"),
            Some(("PermitRootLogin".into(), Sep::Space, true))
        );
        assert_eq!(
            key_regexp("^log\\s*:"),
            Some(("log".into(), Sep::Colon, true))
        );
        for r in [
            "^SELINUX",
            "^#?SELINUX\\s*=",
            "^#?SELINUX=",
            "^\\s*SELINUX=",
            "^SELINUX=.*",
            "=",
            "^=",
            "SELINUX\\s*=",
            "^net.ipv4\\s*=",
            "^a b\\s*=",
            "^\\s*=",
            "^KEY *=",
            "^KEY[ \\t]+",
            "^(?i)KEY\\s*=",
        ] {
            assert_eq!(key_regexp(r), None, "{}", r);
        }
    }

    #[test]
    fn key_lines_split_into_sinter_separators() {
        assert_eq!(
            key_line("SELINUX=enforcing", "SELINUX", Sep::Equals),
            Some(("=", "enforcing".into()))
        );
        assert_eq!(
            key_line("max = 10", "max", Sep::Equals),
            Some((" = ", "10".into()))
        );
        assert_eq!(
            key_line("PermitRootLogin no", "PermitRootLogin", Sep::Space),
            Some((" ", "no".into()))
        );
        for (l, k, s) in [
            ("max =10", "max", Sep::Equals),
            ("max= 10", "max", Sep::Equals),
            ("max=10 ", "max", Sep::Equals),
            ("maxx=1", "max", Sep::Equals),
            ("Port  22", "Port", Sep::Space),
            ("Port", "Port", Sep::Space),
            ("Port =22", "Port", Sep::Space),
        ] {
            assert_eq!(key_line(l, k, s), None, "{}", l);
        }
    }

    #[test]
    fn relative_paths_and_markers() {
        assert_eq!(
            relative_to(Path::new("/a/b"), Path::new("/a/b/files/x.conf")).as_deref(),
            Some("files/x.conf")
        );
        assert_eq!(
            relative_to(Path::new("/a/out"), Path::new("/a/pb/files/x")).as_deref(),
            Some("../pb/files/x")
        );
        assert_eq!(
            derived_marker("# {mark} ANSIBLE MANAGED BLOCK"),
            ("#", "ANSIBLE-MANAGED-BLOCK".to_string())
        );
        assert_eq!(
            derived_marker("; {mark} app settings"),
            (";", "app-settings".to_string())
        );
        assert_eq!(derived_marker("{mark}"), ("#", "ansible-block".to_string()));
    }
}
