//! Minimal include scanner, include matcher and placement rule of the
//! managed-publication pipeline (plugin-platform §6.4, §6.8; threat model
//! TP-14, TP-15, TP-18; audit B-3/B-4, condition C-4).
//!
//! This is the only parsing of a product's main configuration the platform
//! does before a dialect renderer exists. Per dialect family it recognises
//! include directives at the contexts the dialect allows them, with comments,
//! quoting and nesting handled by a small tokenizer, and it refuses
//! (`path_refused`, nothing staged, nothing validated, nothing published)
//! everything it cannot read with certainty:
//!
//! - no include of the managed directory, or more than one;
//! - an include of the managed directory in another context than expected;
//! - a variable, `$`-expansion, `Define`d name or backslash escape in an
//!   include argument, more than one argument, an unterminated quote or a
//!   control character;
//! - a relative include the staged tree cannot mirror;
//! - an include outside the declared editable roots that the OS profile does
//!   not list as a live-read include root (TP-14);
//! - a staging directory or validation tree placed where an include of the
//!   live or the candidate configuration could match it or anything inside
//!   it (§6.8 rule 3).
//!
//! Includes are never followed: the scanner reads the bytes it is given (the
//! held-descriptor reader read them) and nothing else. The dialect families
//! here carry no product knowledge: which directive names and contexts count
//! is data of the dialect description ([`DialectSpec`]), which the OS profile
//! of a registered first-party plugin selects (P3+).

use super::reason::ReasonCode;

/// The two families of include syntax the platform reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    /// Brace-structured statements ending in `;` (`include <arg>;`), `#`
    /// comments, single and double quotes (Nginx family).
    Block,
    /// One directive per line, `<Section>`…`</Section>` containers, `#`
    /// comment lines, double quotes (Apache family).
    Line,
}

/// How an include argument selects files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Form {
    /// A pattern: the files directly in a directory whose names match.
    Glob,
    /// A literal path naming one file.
    File,
    /// A literal path naming a directory, read with (per the Apache
    /// documentation, NOT VERIFIED) its subdirectories.
    Directory,
}

/// A dialect description: data, not product code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DialectSpec {
    pub family: Family,
    /// Include directive names (`include`; `Include`, `IncludeOptional`).
    /// Compared case-insensitively for [`Family::Line`], exactly otherwise.
    pub directives: Vec<String>,
    /// Contexts where the managed include is expected: a list of enclosing
    /// block names, outermost first; `[]` is the main (server config) level.
    pub contexts: Vec<Vec<String>>,
    /// The base directory of relative include arguments (Nginx: the directory
    /// of the main file; Apache: `ServerRoot`, NOT VERIFIED).
    pub relative_base: String,
    /// Whether a literal argument may name a directory (Apache) or always
    /// names a file (Nginx).
    pub literal_may_be_directory: bool,
    /// Whether a relative include resolves inside the staged tree (Nginx:
    /// against the directory of the `-c` file, so the tree mirrors it, PoC
    /// T2) or against a base outside the tree (Apache: `ServerRoot`,
    /// measured on Rocky Linux 10 with httpd 2.4.63 in v1.18.0 P4: the live
    /// file is read in place and must stay inside the declared roots).
    pub relative_in_tree: bool,
}

/// One include directive found by the scanner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Include {
    /// The argument as written (unquoted).
    pub arg: String,
    /// The argument made absolute against the dialect's relative base.
    pub resolved: String,
    pub relative: bool,
    pub form: Form,
    /// Enclosing block names, outermost first.
    pub context: Vec<String>,
    /// Byte range of the argument token in the source, quotes included.
    pub span: (usize, usize),
    /// The quote character of the token, if it was quoted.
    pub quote: Option<char>,
    pub line: usize,
    /// Whether a directory the argument names or a pattern matches is read
    /// with its contents and subdirectories (the dialect's
    /// `literal_may_be_directory`: Apache, from its source, NOT VERIFIED on
    /// a real httpd). Placement then treats a pattern that matches the
    /// staging directory or an ancestor of it as reaching it (audit P2 M-2).
    pub recursive: bool,
}

fn refuse(m: impl AsRef<str>) -> String {
    ReasonCode::PathRefused.msg(m)
}

fn is_glob(s: &str) -> bool {
    s.contains(['*', '?', '[', '{'])
}

/// Normal-form absolute path join (no `.`/`..`/empty components allowed in
/// either part: the argument is refused instead of normalised).
fn join_abs(base: &str, arg: &str) -> Option<String> {
    let full = if arg.starts_with('/') {
        arg.to_string()
    } else {
        format!("{}/{}", base.trim_end_matches('/'), arg)
    };
    let body = full.strip_prefix('/')?;
    let body = body.strip_suffix('/').unwrap_or(body);
    if body.is_empty() {
        return Some("/".to_string());
    }
    for c in body.split('/') {
        if c.is_empty() || c == "." || c == ".." {
            return None;
        }
    }
    Some(format!("/{}", body))
}

fn arg_certain(a: &str) -> Result<(), &'static str> {
    if a.is_empty() {
        return Err("an empty include argument");
    }
    if a.contains('$') {
        return Err("a variable or $-expansion in an include argument");
    }
    if a.contains('\\') {
        return Err("a backslash escape in an include argument");
    }
    if a.chars().any(char::is_control) {
        return Err("a control character in an include argument");
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Word {
        text: String,
        span: (usize, usize),
        quote: Option<char>,
        line: usize,
    },
    Open(usize),
    Close(usize),
    Semi(usize),
}

/// Block-dialect tokenizer, following the Nginx token rules (audit P2 M-1):
///
/// - a `#` at the start of a token begins a comment to the end of the line;
/// - a quote at the start of a token begins a quoted string; inside it a
///   backslash escapes the next byte (so `\"` does not end the string), and
///   the closing quote must be followed by whitespace, `;` or `{`;
/// - an unquoted word ends at whitespace, `;` or `{`; a backslash escapes the
///   next byte (so `\;` or `\"` stay inside the word);
/// - `{`, `}` and `;` at the start of a token are structure.
///
/// Token text keeps its backslashes as written (an include argument with a
/// backslash is refused later). Everything outside these rules, which the
/// scanner therefore cannot classify with certainty, is an error (refused),
/// never "no include": a quote or `}` inside an unquoted word, a `${`
/// variable brace, a backslash at the end of the input, a control character.
/// Errors carry the line.
fn block_tokens(src: &str) -> Result<Vec<Tok>, String> {
    let b = src.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    let mut line = 1;
    let ctrl = |c: u8| (c < 0x20 && !matches!(c, b'\n' | b'\t' | b'\r')) || c == 0x7f;
    while i < b.len() {
        let c = b[i];
        match c {
            b'\n' => {
                line += 1;
                i += 1;
            }
            b' ' | b'\t' | b'\r' => i += 1,
            b'#' => {
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
            }
            b'{' => {
                out.push(Tok::Open(line));
                i += 1;
            }
            b'}' => {
                out.push(Tok::Close(line));
                i += 1;
            }
            b';' => {
                out.push(Tok::Semi(line));
                i += 1;
            }
            b'"' | b'\'' => {
                let start = i;
                let start_line = line;
                let q = c;
                i += 1;
                let s = i;
                loop {
                    if i >= b.len() {
                        return Err(format!("an unterminated quote (line {})", start_line));
                    }
                    let x = b[i];
                    if ctrl(x) {
                        return Err(format!("a control character (line {})", line));
                    }
                    if x == b'\n' {
                        line += 1;
                    }
                    if x == q {
                        break;
                    }
                    if x == b'\\' {
                        // The escaped byte, whatever it is, is part of the
                        // string (Nginx).
                        i += 1;
                        if i >= b.len() {
                            return Err(format!("an unterminated quote (line {})", start_line));
                        }
                        if ctrl(b[i]) {
                            return Err(format!("a control character (line {})", line));
                        }
                        if b[i] == b'\n' {
                            line += 1;
                        }
                    }
                    i += 1;
                }
                out.push(Tok::Word {
                    text: src[s..i].to_string(),
                    span: (start, i + 1),
                    quote: Some(q as char),
                    line: start_line,
                });
                i += 1;
                // nginx also accepts `)` right after a closing quote (an `if`
                // condition such as `($a = "b")`, audit P2 R-L3); the `)`
                // then starts the next word, as it does in nginx.
                if i < b.len() && !matches!(b[i], b' ' | b'\t' | b'\r' | b'\n' | b';' | b'{' | b')')
                {
                    return Err(format!(
                        "a quoted string not followed by a space, ';', '{{' or ')' (line {})",
                        line
                    ));
                }
            }
            _ if ctrl(c) => {
                return Err(format!("a control character (line {})", line));
            }
            _ => {
                let s = i;
                let start_line = line;
                while i < b.len() && !matches!(b[i], b' ' | b'\t' | b'\r' | b'\n' | b';' | b'{') {
                    match b[i] {
                        b'"' | b'\'' => {
                            return Err(format!("a quote inside a word (line {})", line))
                        }
                        b'}' => return Err(format!("a '}}' inside a word (line {})", line)),
                        b'$' if b.get(i + 1) == Some(&b'{') => {
                            return Err(format!("a ${{...}} variable (line {})", line))
                        }
                        b'\\' => {
                            i += 1;
                            if i >= b.len() {
                                return Err(format!(
                                    "a backslash at the end of the configuration (line {})",
                                    line
                                ));
                            }
                            if ctrl(b[i]) {
                                return Err(format!("a control character (line {})", line));
                            }
                            if b[i] == b'\n' {
                                line += 1;
                            }
                        }
                        x if ctrl(x) => return Err(format!("a control character (line {})", line)),
                        _ => {}
                    }
                    i += 1;
                }
                out.push(Tok::Word {
                    text: src[s..i].to_string(),
                    span: (s, i),
                    quote: None,
                    line: start_line,
                });
            }
        }
    }
    Ok(out)
}

fn make_include(
    spec: &DialectSpec,
    text: &str,
    span: (usize, usize),
    quote: Option<char>,
    line: usize,
    context: &[String],
) -> Result<Include, String> {
    arg_certain(text).map_err(|m| refuse(format!("{} (line {})", m, line)))?;
    let relative = !text.starts_with('/');
    let resolved = join_abs(&spec.relative_base, text).ok_or_else(|| {
        refuse(format!(
            "an include argument that is not a normal path (line {})",
            line
        ))
    })?;
    let form = if is_glob(text) {
        Form::Glob
    } else if spec.literal_may_be_directory {
        Form::Directory
    } else {
        Form::File
    };
    Ok(Include {
        arg: text.to_string(),
        resolved,
        relative,
        form,
        context: context.to_vec(),
        span,
        quote,
        line,
        recursive: spec.literal_may_be_directory,
    })
}

fn scan_block(spec: &DialectSpec, src: &str) -> Result<Vec<Include>, String> {
    let toks = block_tokens(src).map_err(refuse)?;
    let mut stack: Vec<String> = Vec::new();
    let mut stmt: Vec<&Tok> = Vec::new();
    let mut found = Vec::new();
    for t in &toks {
        match t {
            Tok::Word { .. } => stmt.push(t),
            Tok::Semi(line) => {
                if let Some(Tok::Word { text: name, .. }) = stmt.first() {
                    if name.contains('\\') {
                        // An escaped directive name: which directive it is
                        // depends on the product's unescaping rules.
                        return Err(refuse(format!(
                            "a directive name with a backslash escape (line {})",
                            line
                        )));
                    }
                    if spec.directives.iter().any(|d| d == name) {
                        if stmt.len() != 2 {
                            return Err(refuse(format!(
                                "an include with {} arguments (line {})",
                                stmt.len() - 1,
                                line
                            )));
                        }
                        if let Tok::Word {
                            text,
                            span,
                            quote,
                            line,
                        } = stmt[1]
                        {
                            found.push(make_include(spec, text, *span, *quote, *line, &stack)?);
                        }
                    }
                } else if !stmt.is_empty() {
                    return Err(refuse(format!(
                        "a statement without a name (line {})",
                        line
                    )));
                }
                stmt.clear();
            }
            Tok::Open(line) => {
                let name = match stmt.first() {
                    Some(Tok::Word { text, .. }) => text.clone(),
                    _ => return Err(refuse(format!("a block without a name (line {})", line))),
                };
                if name.contains('\\') {
                    return Err(refuse(format!(
                        "a block name with a backslash escape (line {})",
                        line
                    )));
                }
                if spec.directives.contains(&name) {
                    return Err(refuse(format!(
                        "an include used as a block (line {})",
                        line
                    )));
                }
                stack.push(name);
                stmt.clear();
            }
            Tok::Close(line) => {
                if !stmt.is_empty() || stack.pop().is_none() {
                    return Err(refuse(format!("unbalanced braces (line {})", line)));
                }
            }
        }
    }
    if !stmt.is_empty() || !stack.is_empty() {
        return Err(refuse("the configuration ends inside a statement or block"));
    }
    Ok(found)
}

/// One directive line of a [`Family::Line`] configuration, as the walker
/// sees it.
struct LineDirective<'a> {
    name: &'a str,
    /// The text after the name, without the surrounding blanks.
    args: &'a str,
    /// Byte offset of `args` in the source.
    arg_off: usize,
    line: usize,
    /// Enclosing containers, lower-case, outermost first.
    context: &'a [String],
    /// Whether the line continues the previous one or is continued.
    continued: bool,
}

/// Walk the directive lines of a [`Family::Line`] configuration (Apache):
/// comment lines and blank lines skipped, `<Section>`…`</Section>`
/// containers tracked (unbalanced or unclosed ones refused), control
/// characters refused.
fn walk_line(
    src: &str,
    on: &mut dyn FnMut(&LineDirective<'_>) -> Result<(), String>,
) -> Result<(), String> {
    let mut stack: Vec<String> = Vec::new();
    let mut offset = 0usize;
    let mut continued = false;
    for (idx, raw) in src.split_inclusive('\n').enumerate() {
        let line_no = idx + 1;
        let start = offset;
        offset += raw.len();
        let body = raw.trim_end_matches(['\n', '\r']);
        let was_continued = continued;
        continued = body.ends_with('\\');
        let trimmed = body.trim_start_matches([' ', '\t']);
        let lead = body.len() - trimmed.len();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.chars().any(|c| c.is_control() && c != '\t') {
            return Err(refuse(format!("a control character (line {})", line_no)));
        }
        let first_end = trimmed.find([' ', '\t']).unwrap_or(trimmed.len());
        let first = &trimmed[..first_end];
        if let Some(rest) = first.strip_prefix("</") {
            let name = rest.trim_end_matches('>').to_ascii_lowercase();
            match stack.pop() {
                Some(open) if open == name => {}
                _ => {
                    return Err(refuse(format!(
                        "an unbalanced container (line {})",
                        line_no
                    )))
                }
            }
            continue;
        }
        if let Some(rest) = first.strip_prefix('<') {
            if !trimmed.ends_with('>') {
                return Err(refuse(format!(
                    "a container line that is not closed (line {})",
                    line_no
                )));
            }
            stack.push(rest.trim_end_matches('>').to_ascii_lowercase());
            continue;
        }
        let args = trimmed[first_end..].trim_matches([' ', '\t']);
        let arg_off = start
            + lead
            + first_end
            + (trimmed[first_end..].len()
                - trimmed[first_end..].trim_start_matches([' ', '\t']).len());
        on(&LineDirective {
            name: first,
            args,
            arg_off,
            line: line_no,
            context: &stack,
            continued: was_continued || continued,
        })?;
    }
    if !stack.is_empty() {
        return Err(refuse("the configuration ends inside a container"));
    }
    Ok(())
}

/// One argument: `(text, quote, span)`.
type LineArg<'a> = (&'a str, Option<char>, (usize, usize));

/// The single argument of a [`Family::Line`] directive: one double-quoted
/// string or one word without blanks or quotes. `(text, quote, span)`.
fn line_one_arg<'a>(d: &LineDirective<'a>, what: &str) -> Result<LineArg<'a>, String> {
    let args = d.args;
    if let Some(inner) = args.strip_prefix('"') {
        let Some(inner) = inner.strip_suffix('"') else {
            return Err(refuse(format!("an unterminated quote (line {})", d.line)));
        };
        if inner.contains('"') {
            return Err(refuse(format!(
                "{} with several arguments (line {})",
                what, d.line
            )));
        }
        Ok((inner, Some('"'), (d.arg_off, d.arg_off + args.len())))
    } else {
        if args.contains([' ', '\t', '"', '\'']) {
            return Err(refuse(format!(
                "{} with several arguments or quotes inside (line {})",
                what, d.line
            )));
        }
        Ok((args, None, (d.arg_off, d.arg_off + args.len())))
    }
}

fn scan_line(spec: &DialectSpec, src: &str) -> Result<Vec<Include>, String> {
    let mut found = Vec::new();
    walk_line(src, &mut |d| {
        if !spec
            .directives
            .iter()
            .any(|n| n.eq_ignore_ascii_case(d.name))
        {
            return Ok(());
        }
        if d.continued {
            return Err(refuse(format!(
                "an include on a continued line (line {})",
                d.line
            )));
        }
        let (text, quote, span) = line_one_arg(d, "an include")?;
        found.push(make_include(spec, text, span, quote, d.line, d.context)?);
        Ok(())
    })?;
    Ok(found)
}

/// One occurrence of a named [`Family::Line`] directive with a single
/// literal argument (v1.18.0 P4: `ServerRoot`, `PidFile`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LineValue {
    /// The argument, unquoted.
    pub value: String,
    pub line: usize,
    /// Enclosing containers, outermost first (`[]`: server config level).
    pub context: Vec<String>,
}

/// Every occurrence of the directive `name` (case-insensitive) in a
/// [`Family::Line`] configuration. A continued line, more than one
/// argument, an unterminated quote, a `$`/`${...}` expansion, a backslash or
/// a control character in the argument refuses (`path_refused`): the value
/// would depend on rules the scanner does not implement.
pub fn line_values(src: &str, name: &str) -> Result<Vec<LineValue>, String> {
    line_values_with(src, name, false)
}

/// [`line_values`], but an argument that is exactly `${NAME}` (one variable
/// of `[A-Z][A-Z0-9_]*`, nothing else) is returned as written for the caller
/// to resolve from OS-profile data (v1.18.0 P4-R1, Ubuntu `PidFile
/// ${APACHE_PID_FILE}`). Any other `$` still refuses.
pub fn line_values_with(
    src: &str,
    name: &str,
    allow_define: bool,
) -> Result<Vec<LineValue>, String> {
    let mut out = Vec::new();
    walk_line(src, &mut |d| {
        if !d.name.eq_ignore_ascii_case(name) {
            return Ok(());
        }
        if d.continued {
            return Err(refuse(format!(
                "a {} directive on a continued line (line {})",
                name, d.line
            )));
        }
        let (text, _, _) = line_one_arg(d, &format!("a {} directive", name))?;
        let one_define = allow_define
            && text
                .strip_prefix("${")
                .and_then(|r| r.strip_suffix('}'))
                .is_some_and(super::osprofile::define_name_ok);
        if one_define {
            out.push(LineValue {
                value: text.to_string(),
                line: d.line,
                context: d.context.to_vec(),
            });
            return Ok(());
        }
        arg_certain(text).map_err(|m| {
            refuse(format!(
                "{} (a {} directive, line {})",
                m.replace("an include argument", "the argument"),
                name,
                d.line
            ))
        })?;
        out.push(LineValue {
            value: text.to_string(),
            line: d.line,
            context: d.context.to_vec(),
        });
        Ok(())
    })?;
    Ok(out)
}

/// RECHECK-P2 R-L1 (v1.18.0 P4): the `ServerRoot` a [`Family::Line`] main
/// configuration resolves its relative includes against must be the one the
/// dialect assumes (`spec.relative_base`).
///
/// Measured on Rocky Linux 10 with httpd 2.4.63 (`httpd -t -f`, no `-d`): a
/// relative `Include` resolves against the `ServerRoot` in effect at its
/// line, which is the compiled-in default before the first `ServerRoot`
/// directive and the directive's value after it (`-d` only replaces the
/// compiled default); it never resolves against the directory of the `-f`
/// file. So every `ServerRoot` directive must be at the server config level
/// (not inside a container such as `<IfDefine>`, whose condition the scanner
/// does not evaluate), literal, absolute in normal form and equal to the
/// dialect's base, and `compiled_default` (OS profile data, measured with
/// `httpd -V`) must be equal to it too. Anything else refuses
/// (`path_refused`): the scanner could not tell which files an include reads.
pub fn check_server_root(
    spec: &DialectSpec,
    src: &str,
    compiled_default: &str,
) -> Result<(), String> {
    if spec.family != Family::Line {
        return Ok(());
    }
    if compiled_default != spec.relative_base {
        return Err(refuse(format!(
            "the compiled-in ServerRoot of the OS profile ({}) is not the configuration root the includes are checked against ({})",
            crate::diff::sanitize_line(compiled_default),
            crate::diff::sanitize_line(&spec.relative_base)
        )));
    }
    for v in line_values(src, "ServerRoot")? {
        if !v.context.is_empty() {
            return Err(refuse(format!(
                "a ServerRoot directive inside a container ({}) (line {}); which ServerRoot applies would depend on a condition Sinter does not evaluate",
                v.context.join(" > "),
                v.line
            )));
        }
        let norm = join_abs("/", &v.value).filter(|_| v.value.starts_with('/'));
        if norm.as_deref() != Some(spec.relative_base.as_str()) {
            return Err(refuse(format!(
                "the ServerRoot directive (line {}) is not {}; relative includes would resolve elsewhere than Sinter checks",
                v.line,
                crate::diff::sanitize_line(&spec.relative_base)
            )));
        }
    }
    Ok(())
}

/// Every include directive of a configuration, or a `path_refused` reason.
pub fn scan(spec: &DialectSpec, src: &str) -> Result<Vec<Include>, String> {
    match spec.family {
        Family::Block => scan_block(spec, src),
        Family::Line => scan_line(spec, src),
    }
}

/// Split a resolved glob into its directory and last component.
fn split_last(p: &str) -> (&str, &str) {
    match p.rsplit_once('/') {
        Some(("", last)) => ("/", last),
        Some((d, last)) => (d, last),
        None => ("", p),
    }
}

/// The one include of the managed directory, checked against the expected
/// contexts and the candidate's file name (the product must read the file
/// Sinter publishes there).
pub fn managed_include<'a>(
    spec: &DialectSpec,
    includes: &'a [Include],
    managed_dir: &str,
    candidate_names: &[&str],
) -> Result<&'a Include, String> {
    let naming: Vec<&Include> = includes
        .iter()
        .filter(|i| match i.form {
            Form::Glob => split_last(&i.resolved).0 == managed_dir,
            Form::Directory => i.resolved == managed_dir,
            Form::File => split_last(&i.resolved).0 == managed_dir,
        })
        .collect();
    let inc = match naming.as_slice() {
        [] => {
            return Err(refuse(format!(
                "the main configuration has no include of the managed directory {}",
                managed_dir
            )))
        }
        [one] => *one,
        _ => {
            return Err(refuse(format!(
            "the main configuration includes the managed directory {} more than once (lines {})",
            managed_dir,
            naming
                .iter()
                .map(|i| i.line.to_string())
                .collect::<Vec<_>>()
                .join(", ")
        )))
        }
    };
    if !spec.contexts.contains(&inc.context) {
        return Err(refuse(format!(
            "the include of the managed directory is in an unexpected context ({}) (line {})",
            if inc.context.is_empty() {
                "main".to_string()
            } else {
                inc.context.join(" > ")
            },
            inc.line
        )));
    }
    if inc.form != Form::Glob {
        return Err(refuse(format!(
            "the include of the managed directory is not a glob over its files (line {})",
            inc.line
        )));
    }
    let pattern = split_last(&inc.resolved).1;
    for n in candidate_names {
        if !glob_match(pattern, n) {
            return Err(refuse(format!(
                "the include of the managed directory (line {}) does not match the managed file name {}",
                inc.line, n
            )));
        }
    }
    Ok(inc)
}

/// The main configuration with the managed include's argument replaced by
/// `<staged_dir>/<pattern>`, Core's dialect code doing the rewrite on the
/// token the scanner found (never a regex on user text).
pub fn rewrite_managed(src: &str, inc: &Include, staged_dir: &str) -> Result<String, String> {
    if !super::fields::path_syntax_ok(staged_dir) {
        return Err(refuse("the staged directory is not a normal absolute path"));
    }
    let pattern = split_last(&inc.resolved).1;
    let new_arg = format!("{}/{}", staged_dir, pattern);
    let quoted = match inc.quote {
        Some(q) => format!("{q}{new_arg}{q}"),
        None => new_arg,
    };
    let (a, b) = inc.span;
    if b > src.len() || a > b || !src.is_char_boundary(a) || !src.is_char_boundary(b) {
        return Err(refuse(
            "the include token is not where the scanner found it",
        ));
    }
    Ok(format!("{}{}{}", &src[..a], quoted, &src[b..]))
}

/// A shell-style glob match of one path component (`*`, `?`, `[...]`); a
/// `{` is never expanded and matches only itself. A leading dot is matched by
/// wildcards (the products' glob behaviour on dot files is not relied on).
pub fn glob_match(pat: &str, name: &str) -> bool {
    fn m(p: &[char], n: &[char]) -> bool {
        match p.first() {
            None => n.is_empty(),
            Some('*') => (0..=n.len()).any(|k| m(&p[1..], &n[k..])),
            Some('?') => !n.is_empty() && m(&p[1..], &n[1..]),
            Some('[') => {
                let Some(end) = p.iter().skip(1).position(|c| *c == ']').map(|e| e + 1) else {
                    return !n.is_empty() && n[0] == '[' && m(&p[1..], &n[1..]);
                };
                if n.is_empty() {
                    return false;
                }
                let set = &p[1..end];
                let (neg, set) = match set.first() {
                    Some('!') | Some('^') => (true, &set[1..]),
                    _ => (false, set),
                };
                let mut hit = false;
                let mut i = 0;
                while i < set.len() {
                    if i + 2 < set.len() && set[i + 1] == '-' {
                        if set[i] <= n[0] && n[0] <= set[i + 2] {
                            hit = true;
                        }
                        i += 3;
                    } else {
                        if set[i] == n[0] {
                            hit = true;
                        }
                        i += 1;
                    }
                }
                hit != neg && m(&p[end + 1..], &n[1..])
            }
            Some(c) => !n.is_empty() && n[0] == *c && m(&p[1..], &n[1..]),
        }
    }
    let p: Vec<char> = pat.chars().collect();
    let n: Vec<char> = name.chars().collect();
    m(&p, &n)
}

/// The directory-listing match the products use when they expand an include
/// pattern (Nginx: glob(3) without `GLOB_PERIOD`; Apache: `APR_FNM_PERIOD`):
/// like [`glob_match`], except that a name starting with `.` is matched only
/// by a pattern that starts with a literal `.`. Used for what the staged tree
/// mirrors, so the validator reads what the product reads (audit P2 L-1);
/// placement keeps the stricter [`glob_match`], which also lets wildcards
/// match dot names (fail closed).
pub fn glob_match_entries(pat: &str, name: &str) -> bool {
    if name.starts_with('.') && !pat.starts_with('.') {
        return false;
    }
    glob_match(pat, name)
}

/// The names Sinter creates under a configuration root (§6.8 rule 1).
pub const SINTER_PREFIXES: &[&str] = &[".sinter-stage.", ".sinter-vtree."];

/// Whether a glob component could match a name Sinter creates
/// (`.sinter-stage.` / `.sinter-vtree.` followed by 8 random letters and
/// digits). Decided by trying representative names for every character
/// class the pattern can distinguish, and otherwise failing closed.
pub fn component_could_match_sinter(pat: &str) -> bool {
    if !is_glob(pat) {
        return SINTER_PREFIXES.iter().any(|p| pat.starts_with(p));
    }
    // The 8 random characters are [A-Za-z0-9]. A pattern that matches one of
    // these probes certainly could match; one whose literal suffix needs a
    // character no Sinter name ends with (a product suffix like `.conf`)
    // certainly cannot. Anything else fails closed.
    let probes = ["AAAAAAAA", "aaaaaaaa", "00000000", "Zz9Aa0zZ", "a1B2c3D4"];
    for pre in SINTER_PREFIXES {
        for p in probes {
            if glob_match(pat, &format!("{}{}", pre, p)) {
                return true;
            }
        }
    }
    let last_meta = pat.rfind(['*', '?', ']', '}']).map(|i| i + 1).unwrap_or(0);
    let suffix = &pat[last_meta..];
    if !suffix.is_empty() && !suffix.bytes().all(|c| c.is_ascii_alphanumeric()) {
        return false;
    }
    let first_meta = pat.find(['*', '?', '[', '{']).unwrap_or(pat.len());
    let prefix = &pat[..first_meta];
    if !prefix.is_empty()
        && !SINTER_PREFIXES
            .iter()
            .any(|sp| sp.starts_with(prefix) || prefix.starts_with(sp))
    {
        return false;
    }
    true
}

/// Whether an include could read an entry Sinter creates directly in `dir`
/// (`.sinter-stage.*` / `.sinter-vtree.*`) or anything inside one.
pub fn include_could_reach(inc: &Include, dir: &str) -> bool {
    let comps = |p: &str| -> Vec<String> {
        p.split('/')
            .filter(|c| !c.is_empty())
            .map(str::to_string)
            .collect()
    };
    let d = comps(dir);
    let p = comps(&inc.resolved);
    match inc.form {
        Form::Directory => {
            // The directory and (NOT VERIFIED) its subdirectories: it reaches
            // `dir`'s entries when it is `dir` or an ancestor of it, and a
            // Sinter entry when it names one below `dir` (audit P2 R-L2).
            if p.len() <= d.len() {
                p.iter().zip(&d).all(|(a, b)| a == b)
            } else {
                p.iter().zip(&d).all(|(a, b)| a == b) && component_could_match_sinter(&p[d.len()])
            }
        }
        Form::File | Form::Glob => {
            if p.len() <= d.len() {
                // A pattern whose every component matches the start of `dir`
                // matches `dir` itself or an ancestor; a dialect that reads a
                // matched directory recursively (Apache) then reads `dir`'s
                // entries, dot entries included (audit P2 M-2). A dialect
                // that reads matched paths as files does not.
                return inc.recursive
                    && inc.form == Form::Glob
                    && p.iter().zip(&d).all(|(pat, name)| glob_match(pat, name));
            }
            if !p.iter().zip(&d).all(|(pat, name)| glob_match(pat, name)) {
                return false;
            }
            component_could_match_sinter(&p[d.len()])
        }
    }
}

/// §6.8 rule 3: refuse placing a staging directory or a validation tree in
/// any of `dirs` when an include of the live or the candidate configuration
/// could match it or anything inside it.
pub fn check_placement(
    live: &[Include],
    candidate: &[Include],
    dirs: &[&str],
) -> Result<(), String> {
    for (which, list) in [("live", live), ("candidate", candidate)] {
        for inc in list {
            for d in dirs {
                if include_could_reach(inc, d) {
                    return Err(refuse(format!(
                        "the include {} (line {} of the {} configuration) could read Sinter's staging directory or validation tree in {}; the resource is refused before anything is written (plugin-platform §6.8)",
                        crate::diff::sanitize_line(&inc.arg),
                        inc.line,
                        which,
                        d
                    )));
                }
            }
        }
    }
    Ok(())
}

fn under_or_equal(p: &str, root: &str) -> bool {
    p == root || super::fields::strictly_under(p, root)
}

/// TP-14: every include must stay inside the declared editable roots (it is
/// mirrored or read in place there) or inside a live-read include root of
/// the OS profile (package-owned, read by the validator in place).
pub fn check_include_roots(
    includes: &[Include],
    editable_roots: &[&str],
    live_read_roots: &[&str],
) -> Result<(), String> {
    for inc in includes {
        let dir = match inc.form {
            Form::Directory => inc.resolved.as_str(),
            Form::File | Form::Glob => split_last(&inc.resolved).0,
        };
        if is_glob(dir) {
            return Err(refuse(format!(
                "an include with a pattern in a directory component (line {})",
                inc.line
            )));
        }
        let ok = editable_roots.iter().any(|r| under_or_equal(dir, r))
            || live_read_roots.iter().any(|r| under_or_equal(dir, r));
        if !ok {
            return Err(refuse(format!(
                "the include {} (line {}) is outside the declared roots and not a live-read include root of the OS profile",
                crate::diff::sanitize_line(&inc.arg),
                inc.line
            )));
        }
    }
    Ok(())
}

/// The relative includes a staged tree must mirror (they resolve inside the
/// tree): literal files only, as paths relative to the dialect's base. A
/// relative glob other than the managed include cannot be mirrored without
/// listing a directory and is refused.
pub fn relative_mirrors(
    spec: &DialectSpec,
    includes: &[Include],
    managed: &Include,
) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    if !spec.relative_in_tree {
        // The relative base is outside the tree (Apache `ServerRoot`): a
        // relative include reads the live file in place, like an absolute
        // one, and `check_include_roots` keeps it inside the declared roots.
        return Ok(out);
    }
    for inc in includes {
        if !inc.relative || inc == managed {
            continue;
        }
        if inc.form != Form::File {
            return Err(refuse(format!(
                "a relative include that the validation tree cannot mirror ({}; line {})",
                crate::diff::sanitize_line(&inc.arg),
                inc.line
            )));
        }
        let rel = inc
            .resolved
            .strip_prefix(&format!("{}/", spec.relative_base.trim_end_matches('/')))
            .unwrap_or("");
        if !crate::fsvtree::relpath_ok(rel) {
            return Err(refuse(format!(
                "a relative include deeper than the validation tree allows (line {})",
                inc.line
            )));
        }
        if !out.contains(&rel.to_string()) {
            out.push(rel.to_string());
        }
    }
    Ok(out)
}

/// §6.8 rule 5: names in a managed root that are Sinter leftovers.
pub fn is_leftover_name(name: &str) -> bool {
    SINTER_PREFIXES.iter().any(|p| {
        name.strip_prefix(p)
            .is_some_and(|r| !r.is_empty() && r.bytes().all(|c| c.is_ascii_alphanumeric()))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nginx() -> DialectSpec {
        DialectSpec {
            family: Family::Block,
            directives: vec!["include".into()],
            contexts: vec![vec![], vec!["http".into()]],
            relative_base: "/etc/nginx".into(),
            literal_may_be_directory: false,
            relative_in_tree: true,
        }
    }

    fn apache() -> DialectSpec {
        DialectSpec {
            family: Family::Line,
            directives: vec!["Include".into(), "IncludeOptional".into()],
            contexts: vec![vec![]],
            relative_base: "/etc/httpd".into(),
            literal_may_be_directory: true,
            relative_in_tree: false,
        }
    }

    const EL_NGINX: &str = "user nginx;\n\
        # include /etc/shadow;  a comment is not an include\n\
        include /usr/share/nginx/modules/*.conf;\n\
        events { worker_connections 1024; }\n\
        http {\n    include             /etc/nginx/mime.types;\n    default_type        application/octet-stream;\n\
        \x20   include /etc/nginx/conf.d/*.conf;\n    server {\n        listen 80;\n        include /etc/nginx/default.d/*.conf;\n        location / { }\n    }\n}\n";

    #[test]
    fn the_block_scanner_finds_includes_with_their_context() {
        let inc = scan(&nginx(), EL_NGINX).unwrap();
        let got: Vec<(&str, Vec<String>, Form)> = inc
            .iter()
            .map(|i| (i.resolved.as_str(), i.context.clone(), i.form))
            .collect();
        assert_eq!(
            got,
            vec![
                ("/usr/share/nginx/modules/*.conf", vec![], Form::Glob),
                (
                    "/etc/nginx/mime.types",
                    vec!["http".to_string()],
                    Form::File
                ),
                (
                    "/etc/nginx/conf.d/*.conf",
                    vec!["http".to_string()],
                    Form::Glob
                ),
                (
                    "/etc/nginx/default.d/*.conf",
                    vec!["http".to_string(), "server".to_string()],
                    Form::Glob
                ),
            ]
        );
        let m =
            managed_include(&nginx(), &inc, "/etc/nginx/conf.d", &["sinter-docs.conf"]).unwrap();
        assert_eq!(m.line, 8);
        let staged =
            rewrite_managed(EL_NGINX, m, "/etc/nginx/.sinter-vtree.Ab12Cd34/conf.d").unwrap();
        assert!(staged.contains("include /etc/nginx/.sinter-vtree.Ab12Cd34/conf.d/*.conf;"));
        // Only that token changed.
        assert_eq!(
            staged.replace(
                "/etc/nginx/.sinter-vtree.Ab12Cd34/conf.d/*.conf",
                "/etc/nginx/conf.d/*.conf"
            ),
            EL_NGINX
        );
        // A relative include resolves against the base and keeps its quotes in the rewrite.
        let src = "http { include 'conf.d/*.conf'; include mime.types; }\n";
        let inc = scan(&nginx(), src).unwrap();
        assert!(inc[0].relative && inc[0].quote == Some('\''));
        let m = managed_include(&nginx(), &inc, "/etc/nginx/conf.d", &["sinter-a.conf"]).unwrap();
        let out = rewrite_managed(src, m, "/etc/nginx/.sinter-vtree.X/conf.d").unwrap();
        assert_eq!(
            out,
            "http { include '/etc/nginx/.sinter-vtree.X/conf.d/*.conf'; include mime.types; }\n"
        );
        assert_eq!(
            relative_mirrors(&nginx(), &inc, m).unwrap(),
            vec!["mime.types".to_string()]
        );
    }

    #[test]
    fn the_managed_include_must_be_certain_and_unique() {
        let n = nginx();
        let refused = |src: &str, why: &str| {
            let r = scan(&n, src).and_then(|inc| {
                managed_include(&n, &inc, "/etc/nginx/conf.d", &["sinter-a.conf"]).map(|_| ())
            });
            let e = r.expect_err(why);
            assert!(e.starts_with("path_refused: "), "{why}: {e}");
        };
        refused("http { }\n", "no include");
        refused(
            "http { include conf.d/*.conf; include /etc/nginx/conf.d/*.conf; }\n",
            "twice",
        );
        refused(
            "http { server { include conf.d/*.conf; } }\n",
            "other context",
        );
        refused("http { include $prefix/conf.d/*.conf; }\n", "variable");
        refused("http { include \"conf.d/\\x2a.conf\"; }\n", "backslash");
        refused("http { include conf.d/*.conf extra; }\n", "two arguments");
        refused("http { include \"conf.d/*.conf; }\n", "unterminated quote");
        refused("http { include conf.d/*.conf; \n", "unbalanced");
        refused("http { include conf.d/*.conf; } }\n", "extra close");
        refused(
            "http { include conf.d/*.cnf; }\n",
            "pattern does not match the file",
        );
        refused(
            "http { include conf.d/sinter-a.conf; }\n",
            "literal file, not a glob",
        );
        refused("http { include ../etc/conf.d/*.conf; }\n", "dot-dot");
        refused(
            "http { include conf.d/*.conf\u{1b}; }\n",
            "control character",
        );
        refused("http { incl\"ude conf.d/*.conf; }\n", "quote inside a word");
        // A comment hides an include; a quoted '#' is not a comment.
        let inc = scan(
            &n,
            "http { # include conf.d/*.conf;\n include \"conf.d/*.conf\"; }\n",
        )
        .unwrap();
        assert_eq!(inc.len(), 1);
    }

    const EL_HTTPD: &str = "ServerRoot \"/etc/httpd\"\nListen 80\nInclude conf.modules.d/*.conf\n<Directory \"/var/www\">\n    AllowOverride None\n</Directory>\n<IfModule mime_module>\n    TypesConfig /etc/mime.types\n</IfModule>\nIncludeOptional conf.d/*.conf\n";

    #[test]
    fn the_line_scanner_reads_apache_includes() {
        let a = apache();
        let inc = scan(&a, EL_HTTPD).unwrap();
        assert_eq!(inc.len(), 2);
        assert_eq!(inc[1].resolved, "/etc/httpd/conf.d/*.conf");
        assert!(inc[1].context.is_empty());
        let m = managed_include(&a, &inc, "/etc/httpd/conf.d", &["sinter-www.conf"]).unwrap();
        let out = rewrite_managed(EL_HTTPD, m, "/etc/httpd/.sinter-vtree.Q/conf.d").unwrap();
        assert!(
            out.ends_with("IncludeOptional /etc/httpd/.sinter-vtree.Q/conf.d/*.conf\n"),
            "{out}"
        );
        // Case-insensitive directive names; containers give the context.
        let src = "<VirtualHost *:80>\n  include conf.d/*.conf\n</VirtualHost>\n";
        let inc = scan(&a, src).unwrap();
        assert_eq!(inc[0].context, vec!["virtualhost".to_string()]);
        assert!(managed_include(&a, &inc, "/etc/httpd/conf.d", &["sinter-a.conf"]).is_err());
        // A Define'd name, a continuation, several arguments: refused.
        for bad in [
            "Include ${CONFDIR}/*.conf\n",
            "Include conf.d/*.conf \\\n  more\n",
            "Include conf.d/*.conf other\n",
            "Include \"conf.d/*.conf\n",
            "<IfModule x>\nInclude conf.d/*.conf\n",
            "</IfModule>\n",
        ] {
            assert!(scan(&a, bad).is_err(), "{bad:?}");
        }
        // A literal argument is (possibly) a directory for Apache.
        let inc = scan(&a, "Include conf.d/\n").unwrap();
        assert_eq!(inc[0].form, Form::Directory);
        assert_eq!(inc[0].resolved, "/etc/httpd/conf.d");
    }

    #[test]
    fn placement_is_refused_where_an_include_could_read_a_sinter_entry() {
        // §6.8 rule 6: Apache directory form of the destination directory.
        let a = apache();
        let live = scan(&a, "Include conf.d/\n").unwrap();
        let e = check_placement(&live, &[], &["/etc/httpd/conf.d"]).unwrap_err();
        assert!(e.starts_with("path_refused: ") && e.contains("§6.8"), "{e}");
        // ... and of an ancestor (the conf root holds the tree).
        let live = scan(&a, "Include /etc/httpd\n").unwrap();
        assert!(check_placement(&live, &[], &["/etc/httpd"]).is_err());
        assert!(check_placement(&live, &[], &["/etc/httpd/conf.d"]).is_err());
        // A glob that matches .sinter-* entries.
        for pat in [
            "*",
            ".*",
            ".sinter-*",
            "*[0-9]",
            "?sinter*",
            ".s*",
            "*4",
            "*[!.]",
        ] {
            let live = scan(&nginx(), &format!("http {{ include conf.d/{pat}; }}\n")).unwrap();
            assert!(
                check_placement(&live, &[], &["/etc/nginx/conf.d"]).is_err(),
                "{pat} must be refused"
            );
        }
        // Default layouts: glob form with a product suffix.
        for pat in [
            "*.conf",
            "sinter-*.conf",
            "*.load",
            "[a-z]*.conf",
            "*conf.d",
        ] {
            let live = scan(&nginx(), &format!("http {{ include conf.d/{pat}; }}\n")).unwrap();
            assert!(
                check_placement(&live, &[], &["/etc/nginx/conf.d", "/etc/nginx"]).is_ok(),
                "{pat} must be accepted"
            );
        }
        // A pattern in a directory component that could descend into the tree.
        let live = scan(&nginx(), "include /etc/nginx/*/*.conf;\n").unwrap();
        assert!(check_placement(&live, &[], &["/etc/nginx"]).is_err());
        let live = scan(&nginx(), "include /etc/*/conf.d/*.conf;\n").unwrap();
        assert!(check_placement(&live, &[], &["/etc/nginx"]).is_ok());
        // The candidate configuration is checked too.
        let cand = scan(&nginx(), "http { include conf.d/*; }\n").unwrap();
        let e = check_placement(&[], &cand, &["/etc/nginx/conf.d"]).unwrap_err();
        assert!(e.contains("candidate"), "{e}");
        // A literal file include of a Sinter-shaped name in the directory.
        let live = scan(&nginx(), "include conf.d/.sinter-vtree.Ab12Cd34;\n").unwrap();
        assert!(check_placement(&live, &[], &["/etc/nginx/conf.d"]).is_err());
    }

    #[test]
    fn includes_outside_the_roots_are_refused_unless_live_read() {
        let inc = scan(&nginx(), EL_NGINX).unwrap();
        // /usr/share/nginx/modules is not editable: refused without the live-read root.
        let e = check_include_roots(&inc, &["/etc/nginx"], &[]).unwrap_err();
        assert!(e.contains("/usr/share/nginx/modules/*.conf"), "{e}");
        check_include_roots(&inc, &["/etc/nginx"], &["/usr/share/nginx/modules"]).unwrap();
        let inc = scan(&nginx(), "include /etc/shadow;\n").unwrap();
        assert!(check_include_roots(&inc, &["/etc/nginx"], &["/usr/share/nginx/modules"]).is_err());
        let inc = scan(&nginx(), "include /etc/*/x.conf;\n").unwrap();
        assert!(
            check_include_roots(&inc, &["/etc"], &[]).is_err(),
            "pattern in a directory"
        );
    }

    #[test]
    fn relative_globs_other_than_the_managed_one_cannot_be_mirrored() {
        let n = nginx();
        let src = "http { include conf.d/*.conf; include snippets/*.conf; }\n";
        let inc = scan(&n, src).unwrap();
        let m = managed_include(&n, &inc, "/etc/nginx/conf.d", &["sinter-a.conf"]).unwrap();
        assert!(relative_mirrors(&n, &inc, m).is_err());
        let src = "http { include conf.d/*.conf; include a/b/c/d/e.types; }\n";
        let inc = scan(&n, src).unwrap();
        let m = managed_include(&n, &inc, "/etc/nginx/conf.d", &["sinter-a.conf"]).unwrap();
        assert!(relative_mirrors(&n, &inc, m).is_err(), "deeper than 4");
    }

    #[test]
    fn glob_and_leftover_names() {
        assert!(glob_match("*.conf", "a.conf"));
        assert!(!glob_match("*.conf", "a.cnf"));
        assert!(glob_match("[a-c]?x", "bzx"));
        assert!(!glob_match("[!a-c]x", "ax"));
        assert!(glob_match("*", ".hidden"));
        assert!(is_leftover_name(".sinter-vtree.Ab12Cd34"));
        assert!(is_leftover_name(".sinter-stage.x"));
        assert!(!is_leftover_name(".sinter-vtree."));
        assert!(!is_leftover_name("sinter-docs.conf"));
        assert!(!is_leftover_name(".sinter-vtree.a/b"));
    }

    #[test]
    fn m1_backslash_escapes_follow_the_nginx_rules_or_are_refused() {
        // Audit P2 M-1 PoC: nginx reads line 2 as one string ` " `, then the
        // include on line 3; the old tokenizer returned Ok([]).
        let src = "http {\nadd_header X \" \\\" \";\ninclude /etc/nginx/conf.d/*.conf;\nadd_header Y \\\";\n}\n";
        let inc = scan(&nginx(), src).unwrap();
        assert_eq!(inc.len(), 1, "{inc:?}");
        assert_eq!(inc[0].arg, "/etc/nginx/conf.d/*.conf");
        assert_eq!(inc[0].context, vec!["http".to_string()]);
        assert_eq!(inc[0].line, 3);
        // The managed include and placement now see it.
        assert!(managed_include(&nginx(), &inc, "/etc/nginx/conf.d", &["sinter-a.conf"]).is_ok());
        // Same with single quotes, and an escaped quote of the other kind.
        let src =
            "http {\nadd_header X ' \\' ';\nadd_header Z \"it's\";\ninclude conf.d/*.conf;\n}\n";
        let inc = scan(&nginx(), src).unwrap();
        assert_eq!(inc.len(), 1, "{inc:?}");
        // A second include hidden behind an escaped quote is found, so the
        // uniqueness rule refuses.
        let src = "http {\nadd_header X \"\\\"\";\ninclude conf.d/*.conf;\nset $a \\\";\ninclude conf.d/*.conf;\n}\n";
        let inc = scan(&nginx(), src).unwrap();
        assert_eq!(inc.len(), 2, "{inc:?}");
        assert!(managed_include(&nginx(), &inc, "/etc/nginx/conf.d", &["sinter-a.conf"]).is_err());
        // Escaped terminators stay inside a word: `\;` does not end the
        // statement (nginx), so the include below is a separate statement.
        let src = "http {\nreturn 200 a\\;b;\ninclude conf.d/*.conf;\n}\n";
        assert_eq!(scan(&nginx(), src).unwrap().len(), 1);
        // A regex with backslashes (common in location blocks) is read.
        let src = "http { server { location ~ \\.php$ { return 404; } include conf.d/*.conf; } }\n";
        let inc = scan(&nginx(), src).unwrap();
        assert_eq!(
            inc[0].context,
            vec!["http".to_string(), "server".to_string()]
        );
        // A backslash in the include argument itself is refused.
        for src in [
            "include \"/etc/nginx/conf.d/\\*.conf\";\n",
            "include /etc/nginx/conf.d/\\*.conf;\n",
            "include /etc/nginx/conf\\ d/*.conf;\n",
        ] {
            let e = scan(&nginx(), src).unwrap_err();
            assert!(e.starts_with("path_refused: "), "{src:?}: {e}");
        }
        // Everything the tokenizer cannot classify is refused, never "no
        // include".
        for (src, why) in [
            (
                "http { add_header X \"a\\\"; include x.conf; }\n",
                "unterminated quote",
            ),
            ("add_header X \\", "backslash at the end"),
            ("add_header X \"a\"b;\ninclude x.conf;\n", "not followed by"),
            ("add_header X \"a\"#c\n;\n", "not followed by"),
            ("add_header X a\"b;\n", "quote inside a word"),
            ("add_header X a}b;\ninclude x.conf;\n", "inside a word"),
            ("set $a ${b}c;\ninclude x.conf;\n", "variable"),
            ("inc\\lude x.conf;\n", "directive name with a backslash"),
            ("\"inc\\lude\" x.conf;\n", "directive name with a backslash"),
            (
                "ht\\tp { include x.conf; }\n",
                "block name with a backslash",
            ),
            ("add_header X \"a\u{1}\";\n", "control character"),
            ("add_header X a\\\u{1};\n", "control character"),
        ] {
            let e = scan(&nginx(), src).unwrap_err();
            assert!(
                e.starts_with("path_refused: ") && e.contains(why),
                "{src:?}: {e}"
            );
        }
        // M-1 (P3 real-host): nginx 1.26.3 on Rocky Linux 10 followed the
        // include in each of these configurations (an invalid directive in
        // the included file made `nginx -t` fail, a valid one passed). The
        // scanner must find the same include, and nothing else.
        for (src, arg) in [
            (
                "events {}\nhttp {\nadd_header X \" \\\" \";\ninclude /d/bad/*.conf;\nadd_header Y \\\";\n}\n",
                "/d/bad/*.conf",
            ),
            (
                "events {}\nhttp {\nadd_header X ' \\' ';\nadd_header Z \"it's\";\ninclude bad/*.conf;\n}\n",
                "bad/*.conf",
            ),
            (
                "events {}\nhttp {\nadd_header X \"\\\"\";\ninclude /d/bad/*.conf;\nadd_header W \\\";\n}\n",
                "/d/bad/*.conf",
            ),
            (
                "events {}\nhttp { server { location ~ \\.php$ { return 404; } include /d/bad/*.conf; } }\n",
                "/d/bad/*.conf",
            ),
        ] {
            let inc = scan(&nginx(), src).unwrap_or_else(|e| panic!("{src:?}: {e}"));
            assert_eq!(inc.len(), 1, "{src:?}: {inc:?}");
            assert_eq!(inc[0].arg, arg, "{src:?}");
        }
        // R-L3: `)` right after a closing quote (an `if` condition) is read
        // as nginx reads it, and the include after it is found.
        let src =
            "http { server { if ($http_x = \"b\") { return 404; } include conf.d/*.conf; } }\n";
        let inc = scan(&nginx(), src).unwrap();
        assert_eq!(inc.len(), 1, "{inc:?}");
        assert_eq!(inc[0].arg, "conf.d/*.conf");
        let src = "http { server { if ($http_x = 'b') { return 404; } } include conf.d/*.conf; }\n";
        assert_eq!(scan(&nginx(), src).unwrap().len(), 1);
        // A `#` inside a word is not a comment (nginx), so a statement there
        // is not hidden.
        let src = "add_header X a#b;\ninclude conf.d/*.conf;\n";
        assert_eq!(scan(&nginx(), src).unwrap().len(), 1);
        // A quoted directive name is the directive (nginx reads it so).
        let src = "http { \"include\" conf.d/*.conf; }\n";
        assert_eq!(scan(&nginx(), src).unwrap().len(), 1);
    }

    #[test]
    fn m2_an_apache_glob_matching_the_staging_dir_or_an_ancestor_reaches_it() {
        let a = apache();
        // Audit P2 M-2 PoC: `conf*` matches conf.d, which httpd reads
        // recursively (from its source; NOT VERIFIED on a real httpd).
        let live = scan(&a, "IncludeOptional /etc/httpd/conf*\n").unwrap();
        assert!(live[0].recursive);
        let e = check_placement(&live, &[], &["/etc/httpd/conf.d"]).unwrap_err();
        assert!(e.starts_with("path_refused: ") && e.contains("§6.8"), "{e}");
        for (pat, dir) in [
            ("/etc/httpd/conf?d", "/etc/httpd/conf.d"),
            ("/etc/httpd/[c]onf.d", "/etc/httpd/conf.d"),
            ("/etc/http*", "/etc/httpd/conf.d"),
            ("/etc/*/conf.d", "/etc/httpd/conf.d"),
            ("/e*", "/etc/httpd"),
            ("/*", "/etc/httpd/conf.d"),
            ("conf*", "/etc/httpd/conf.d"),
            ("/etc/httpd/*", "/etc/httpd/conf.d"),
        ] {
            let live = scan(&a, &format!("Include {pat}\n")).unwrap();
            assert!(
                check_placement(&live, &[], &[dir]).is_err(),
                "{pat} must reach {dir}"
            );
        }
        // Patterns that cannot match the directory or an ancestor.
        for (pat, dir) in [
            ("/etc/httpd/conf.modules.d/*.conf", "/etc/httpd/conf.d"),
            ("/etc/httpd/conf.d/*.conf", "/etc/httpd/conf.d"),
            ("/etc/httpd/x*", "/etc/httpd/conf.d"),
            ("/etc/httpd/conf.d/*.conf", "/etc/httpd"),
        ] {
            let live = scan(&a, &format!("Include {pat}\n")).unwrap();
            assert!(
                check_placement(&live, &[], &[dir]).is_ok(),
                "{pat} must not reach {dir}"
            );
        }
        // R-L2: a directory literal that names a Sinter entry below the
        // directory reaches it; one that names another entry does not.
        let mk = |resolved: &str| Include {
            arg: resolved.into(),
            resolved: resolved.into(),
            relative: false,
            form: Form::Directory,
            context: vec![],
            span: (0, 0),
            quote: None,
            line: 1,
            recursive: true,
        };
        for (path, reach) in [
            ("/etc/httpd/conf.d/.sinter-vtree.Ab12Cd34", true),
            ("/etc/httpd/conf.d/.sinter-stage.x/y", true),
            ("/etc/httpd/conf.d/sites", false),
            ("/etc/httpd/conf.d", true),
            ("/etc/httpd", true),
            ("/etc/other/.sinter-vtree.x", false),
        ] {
            assert_eq!(
                include_could_reach(&mk(path), "/etc/httpd/conf.d"),
                reach,
                "{path}"
            );
        }
        // Nginx reads a matched path as a file, never a directory's
        // contents: a glob matching the directory itself is not reaching.
        let live = scan(&nginx(), "include /etc/nginx/conf*;\n").unwrap();
        assert!(!live[0].recursive);
        assert!(check_placement(&live, &[], &["/etc/nginx/conf.d"]).is_ok());
    }

    #[test]
    fn mirror_matching_skips_dot_names_like_the_products() {
        assert!(glob_match_entries("*.conf", "a.conf"));
        assert!(!glob_match_entries("*.conf", ".a.conf"));
        assert!(!glob_match_entries("?a.conf", ".a.conf"));
        assert!(!glob_match_entries("[.]a.conf", ".a.conf"));
        assert!(glob_match_entries(".*.conf", ".a.conf"));
        // Placement keeps the stricter match.
        assert!(glob_match("*.conf", ".a.conf"));
    }

    #[test]
    fn r_l1_server_root_must_be_the_profile_root_at_server_level() {
        let a = apache();
        let ok = "ServerRoot \"/etc/httpd\"\nInclude conf.modules.d/*.conf\n";
        check_server_root(&a, ok, "/etc/httpd").unwrap();
        // Absent: the compiled-in default applies.
        check_server_root(&a, "Include conf.d/*.conf\n", "/etc/httpd").unwrap();
        // Unquoted and with a trailing slash: the same directory.
        check_server_root(&a, "ServerRoot /etc/httpd/\n", "/etc/httpd").unwrap();
        let refused = [
            ("ServerRoot \"/srv/httpd\"\n", "/etc/httpd"),
            ("ServerRoot \"/etc/httpd/../httpd\"\n", "/etc/httpd"),
            ("ServerRoot etc/httpd\n", "/etc/httpd"),
            ("ServerRoot \"${ROOT}\"\n", "/etc/httpd"),
            ("ServerRoot \"/etc/httpd\" extra\n", "/etc/httpd"),
            (
                "<IfDefine X>\nServerRoot \"/etc/httpd\"\n</IfDefine>\n",
                "/etc/httpd",
            ),
            ("ServerRoot \\\n  \"/etc/httpd\"\n", "/etc/httpd"),
            // A second directive later in the file still counts.
            (
                "ServerRoot \"/etc/httpd\"\nInclude conf.d/*.conf\nserverroot /opt\n",
                "/etc/httpd",
            ),
            // The compiled-in default differs from the dialect base.
            ("Include conf.d/*.conf\n", "/usr/local/apache2"),
        ];
        for (src, compiled) in refused {
            let e = check_server_root(&a, src, compiled).unwrap_err();
            assert!(e.starts_with("path_refused"), "{src:?}: {e}");
        }
        // The block family has no ServerRoot.
        check_server_root(&nginx(), "server_root /x;\n", "/x").unwrap();
    }

    #[test]
    fn line_values_report_context_and_refuse_uncertain_arguments() {
        let src = "PidFile run/a.pid\n<IfModule x>\n  PidFile \"/run/b.pid\"\n</IfModule>\n";
        let v = line_values(src, "pidfile").unwrap();
        assert_eq!(v.len(), 2);
        assert_eq!((v[0].value.as_str(), v[0].line), ("run/a.pid", 1));
        assert!(v[0].context.is_empty());
        assert_eq!(v[1].context, vec!["ifmodule".to_string()]);
        for bad in [
            "PidFile \"/run/a.pid\n",
            "PidFile /run/$X.pid\n",
            "PidFile /run/a b\n",
            "<IfModule x>\nPidFile /run/a.pid\n",
            "</IfModule>\n",
        ] {
            assert!(line_values(bad, "PidFile").is_err(), "{bad:?}");
        }
    }
}
