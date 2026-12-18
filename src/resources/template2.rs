//! Template control syntax, `syntax: 2` (v1.18.0 T1; design
//! `vars-facts-when-register-template.md` §14, DESIGN §26.4.1).
//!
//! A small, closed template language on top of the E0 expression evaluator
//! ([`crate::expressions`]): `{{ expr | filter(args) }}`, `{% if %}` /
//! `{% elif %}` / `{% else %}` / `{% endif %}`, `{% for x in expr %}` /
//! `{% for k, v in items(m) %}` with `loop.*` and `{% else %}`,
//! `{# comment #}`, `{% raw %}` / `{% endraw %}` and the `-` whitespace
//! control. There is no include, import, extends, block, macro, call, set,
//! with or filter block, no user-defined filter or function, no recursion,
//! and nothing here reads a file, runs a program, opens a connection or
//! reads the environment: the only inputs are the body text (read once by
//! the load, SR1) and the evaluation scope the engine gives.
//!
//! Rendering is private to [`crate::resources`] (`pub(super)`): the only
//! way to render is [`render`], called by the template resource's rendering
//! (`Engine::render_template_body`), which the template resource, its
//! audit and the AB1 applied digest share. Nothing in the plugin platform
//! can reach it (design §14.8: the plugin definitions' `{{ }}` refusal is a
//! separate trust boundary and stays). The load only parses
//! ([`parse`], through `crate::resources::template_syntax2_check`).
//!
//! Every expression is an E0 expression evaluated by
//! [`crate::expressions::eval_expr`]; the filters that E0 already has
//! (`default`, `length`, `lower`, `upper`, `trim`, `keys`, `values`,
//! `items`) are E0 calls, so their types, Unknown and sensitive propagation
//! are E0's. Loop variables are the one addition: a bare name bound by an
//! enclosing `for` (and `loop` inside a loop) is read as the template-local
//! value `template.__<name>`; the expression grammar itself is unchanged.
//!
//! Limits (design §14.5, OD-T4): body [`MAX_BODY_BYTES`], block nesting
//! [`MAX_BLOCK_DEPTH`], loop iterations [`MAX_ITERATIONS`], evaluation fuel
//! [`MAX_FUEL`], output [`MAX_OUTPUT_BYTES`], and the wall clock
//! [`MAX_RENDER_TIME`] as a non-deterministic safety net behind the fuel.
//! Every limit is an error; nothing is truncated or published.

use crate::expressions::{eval_expr, EvalVal, Expr, ExprError, Func, Scope};
use crate::value::Value;
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

/// Most bytes of a `syntax: 2` body (checked at load and at render).
pub(crate) const MAX_BODY_BYTES: usize = 1024 * 1024;
/// Deepest nesting of `if` / `for` blocks.
pub(crate) const MAX_BLOCK_DEPTH: usize = 16;
/// Most loop iterations of one rendering, nested loops included.
pub(crate) const MAX_ITERATIONS: usize = 100_000;
/// Most evaluation fuel of one rendering: one unit per template node, per
/// loop iteration and per filter, plus the node count of every expression
/// evaluated.
pub(crate) const MAX_FUEL: usize = 1_000_000;
/// Most bytes of the rendered text.
pub(crate) const MAX_OUTPUT_BYTES: usize = 4 * 1024 * 1024;
/// The working keys of a filter applied after a native one (not
/// identifiers, so never a loop variable or a `with.vars` key).
const PIPE_KEY: &str = "__|pipe";
const PIPE_DEFAULT_KEY: &str = "__|pipe_default";
/// Wall-clock safety net behind [`MAX_FUEL`] (non-deterministic).
pub(crate) const MAX_RENDER_TIME: Duration = Duration::from_secs(2);
/// Most filters after one `{{ }}` expression.
pub(crate) const MAX_FILTERS: usize = 8;
/// Largest `indent()` width.
pub(crate) const MAX_INDENT: i64 = 64;
/// The template-local names of loop bindings start with this; a `vars` key
/// or a `template.<name>` reference starting with it is refused.
pub(crate) const LOOP_PREFIX: &str = "__";

/// The `loop.*` fields.
const LOOP_FIELDS: &[&str] = &["index", "index0", "first", "last", "length"];

/// Statements this language deliberately does not have (design §14.3).
const UNSUPPORTED: &[&str] = &[
    "include",
    "import",
    "from",
    "extends",
    "block",
    "endblock",
    "macro",
    "endmacro",
    "call",
    "endcall",
    "set",
    "endset",
    "with",
    "endwith",
    "filter",
    "endfilter",
    "autoescape",
    "endautoescape",
    "do",
    "break",
    "continue",
];

/// Names a loop variable may not have: namespaces, keywords, `loop`, and
/// the E0 function names.
const RESERVED_NAMES: &[&str] = &[
    "vars",
    "facts",
    "probes",
    "registers",
    "resources",
    "outputs",
    "item",
    "result",
    "template",
    "loop",
    "true",
    "false",
    "null",
    "in",
    "not",
    "is",
    "and",
    "or",
    "if",
    "elif",
    "else",
    "endif",
    "for",
    "endfor",
    "raw",
    "endraw",
    "defined",
    "length",
    "lower",
    "upper",
    "trim",
    "starts_with",
    "ends_with",
    "version_compare",
    "keys",
    "values",
    "items",
];

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// A parse or render error. [`TemplateError::message`] may name template
/// text (a filter, a statement, an expression error); [`TemplateError::redacted`]
/// carries only the code, the position and a fixed category, for sensitive
/// templates. Neither ever carries a value.
#[derive(Debug, Clone)]
pub(crate) struct TemplateError {
    pub(crate) code: &'static str,
    pub(crate) pos: Option<(usize, usize)>,
    detail: String,
    category: &'static str,
}

impl TemplateError {
    fn new(code: &'static str, pos: Option<(usize, usize)>, detail: impl Into<String>) -> Self {
        TemplateError {
            code,
            pos,
            detail: detail.into(),
            category: code_category(code),
        }
    }

    fn expr(pos: (usize, usize), e: ExprError) -> Self {
        TemplateError {
            code: "template_expression",
            pos: Some(pos),
            category: e.category(),
            detail: e.0,
        }
    }

    fn at(&self) -> String {
        match self.pos {
            Some((l, c)) => format!("line {l}, column {c}: "),
            None => String::new(),
        }
    }

    /// The full message (no value; may name template text).
    pub(crate) fn message(&self) -> String {
        if self.code == "template_expression" {
            format!("{}{}", self.at(), self.detail)
        } else {
            format!("{}{}: {}", self.at(), self.code, self.detail)
        }
    }

    /// The message for a sensitive template: code, position, category.
    pub(crate) fn redacted(&self) -> String {
        if self.code == "template_expression" {
            format!("{}{}", self.at(), self.category)
        } else {
            format!("{}{}: {}", self.at(), self.code, self.category)
        }
    }
}

fn code_category(code: &'static str) -> &'static str {
    match code {
        "template_too_large" => "template body too large",
        "template_too_deep" => "blocks nested too deeply",
        "template_iteration_limit" => "loop iteration limit",
        "template_fuel_exhausted" => "evaluation limit",
        "template_output_limit" => "output too large",
        "template_timeout" => "time limit (non-deterministic safety limit)",
        "template_unsupported" => "unsupported statement",
        "template_type_error" => "type error",
        "template_loop_variable" => "invalid loop variable",
        "template_unknown_filter" => "unknown filter",
        "template_reserved_name" => "reserved name",
        _ => "template syntax error",
    }
}

// ---------------------------------------------------------------------------
// Tree
// ---------------------------------------------------------------------------

type Pos = (usize, usize);

#[derive(Debug, Clone)]
enum Node {
    Text(String),
    Out {
        pos: Pos,
        /// The base expression with its leading E0 filters folded in.
        expr: Expr,
        cost: usize,
        /// The filters after the first one E0 does not have.
        rest: Vec<Filter>,
    },
    If {
        branches: Vec<Branch>,
        otherwise: Vec<Node>,
    },
    For {
        pos: Pos,
        first: String,
        second: Option<String>,
        iter: Expr,
        cost: usize,
        /// Whether the body reads `loop.*` (the map is built only then).
        uses_loop: bool,
        body: Vec<Node>,
        otherwise: Vec<Node>,
    },
}

#[derive(Debug, Clone)]
struct Branch {
    pos: Pos,
    cond: Expr,
    cost: usize,
    body: Vec<Node>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FilterKind {
    Default,
    Length,
    Lower,
    Upper,
    Trim,
    Keys,
    Values,
    Items,
    Join,
    Indent,
    Sort,
    Quote,
    Str,
}

impl FilterKind {
    fn from_name(n: &str) -> Option<FilterKind> {
        Some(match n {
            "default" => FilterKind::Default,
            "length" => FilterKind::Length,
            "lower" => FilterKind::Lower,
            "upper" => FilterKind::Upper,
            "trim" => FilterKind::Trim,
            "keys" => FilterKind::Keys,
            "values" => FilterKind::Values,
            "items" => FilterKind::Items,
            "join" => FilterKind::Join,
            "indent" => FilterKind::Indent,
            "sort" => FilterKind::Sort,
            "quote" => FilterKind::Quote,
            "string" => FilterKind::Str,
            _ => return None,
        })
    }

    fn name(self) -> &'static str {
        match self {
            FilterKind::Default => "default",
            FilterKind::Length => "length",
            FilterKind::Lower => "lower",
            FilterKind::Upper => "upper",
            FilterKind::Trim => "trim",
            FilterKind::Keys => "keys",
            FilterKind::Values => "values",
            FilterKind::Items => "items",
            FilterKind::Join => "join",
            FilterKind::Indent => "indent",
            FilterKind::Sort => "sort",
            FilterKind::Quote => "quote",
            FilterKind::Str => "string",
        }
    }

    /// The E0 function of a filter E0 already has.
    fn e0(self) -> Option<Func> {
        Some(match self {
            FilterKind::Length => Func::Length,
            FilterKind::Lower => Func::Lower,
            FilterKind::Upper => Func::Upper,
            FilterKind::Trim => Func::Trim,
            FilterKind::Keys => Func::Keys,
            FilterKind::Values => Func::Values,
            FilterKind::Items => Func::Items,
            _ => return None,
        })
    }

    /// (least, most) positional arguments.
    fn arity(self) -> (usize, usize) {
        match self {
            FilterKind::Default => (1, 1),
            FilterKind::Join => (0, 1),
            FilterKind::Indent => (1, 2),
            _ => (0, 0),
        }
    }
}

#[derive(Debug, Clone)]
struct Filter {
    kind: FilterKind,
    args: Vec<Expr>,
}

/// A parsed `syntax: 2` body.
#[derive(Debug, Clone)]
pub(crate) struct Template {
    nodes: Vec<Node>,
}

/// The expressions of a body, for the load-time checks (undefined names,
/// registers, optional variables, facts, sensitivity, static types).
#[derive(Debug, Default)]
pub(crate) struct Expressions<'t> {
    /// Every expression (outputs with their folded filters, filter
    /// arguments, conditions, loop sources), with the optional variables
    /// an enclosing `{% if defined(vars.x) %}` branch guards (design §6.3:
    /// inside that branch the variable has a value).
    pub(crate) all: Vec<(&'t Expr, Vec<String>)>,
    /// `if` / `elif` conditions (must be booleans).
    pub(crate) conds: Vec<&'t Expr>,
    /// `for` sources (must be lists).
    pub(crate) iters: Vec<&'t Expr>,
}

impl Template {
    pub(crate) fn expressions(&self) -> Expressions<'_> {
        let mut out = Expressions::default();
        walk_exprs(&self.nodes, &mut Vec::new(), &mut out);
        out
    }
}

/// The variables `defined(vars.x)` guards when the condition is true: the
/// condition itself, or an operand of a top-level `&&`.
fn defined_guards(cond: &Expr) -> Vec<String> {
    let one = |e: &Expr| match e {
        Expr::Call(Func::Defined, a) => match a.as_slice() {
            [Expr::Var(n)] => Some(n.clone()),
            _ => None,
        },
        _ => None,
    };
    match cond {
        Expr::And(items) => items.iter().filter_map(one).collect(),
        e => one(e).into_iter().collect(),
    }
}

fn walk_exprs<'t>(nodes: &'t [Node], guards: &mut Vec<String>, out: &mut Expressions<'t>) {
    for n in nodes {
        match n {
            Node::Text(_) => {}
            Node::Out { expr, rest, .. } => {
                out.all.push((expr, guards.clone()));
                for f in rest {
                    out.all.extend(f.args.iter().map(|a| (a, guards.clone())));
                }
            }
            Node::If {
                branches,
                otherwise,
            } => {
                for b in branches {
                    out.all.push((&b.cond, guards.clone()));
                    out.conds.push(&b.cond);
                    let before = guards.len();
                    guards.extend(defined_guards(&b.cond));
                    walk_exprs(&b.body, guards, out);
                    guards.truncate(before);
                }
                walk_exprs(otherwise, guards, out);
            }
            Node::For {
                iter,
                body,
                otherwise,
                ..
            } => {
                out.all.push((iter, guards.clone()));
                out.iters.push(iter);
                walk_exprs(body, guards, out);
                walk_exprs(otherwise, guards, out);
            }
        }
    }
}

/// The number of nodes of an expression (its fuel cost). The tree is
/// bounded ([`crate::expressions::MAX_EXPR_DEPTH`] plus [`MAX_FILTERS`]).
fn expr_cost(e: &Expr) -> usize {
    1 + e.children().into_iter().map(expr_cost).sum::<usize>()
}

// ---------------------------------------------------------------------------
// Lexing the body into tags
// ---------------------------------------------------------------------------

#[derive(Debug)]
enum Tok {
    Text(String),
    /// The content of a raw block: text that no marker outside trims.
    Raw(String),
    Expr {
        pos: Pos,
        text: String,
    },
    Stmt {
        pos: Pos,
        text: String,
    },
}

struct Tag {
    tok: Tok,
    trim_left: bool,
    trim_right: bool,
}

struct Body {
    chars: Vec<char>,
    /// (line, column) of each char, 1-based.
    line_starts: Vec<usize>,
}

impl Body {
    fn new(text: &str) -> Body {
        let chars: Vec<char> = text.chars().collect();
        let mut line_starts = vec![0];
        for (i, c) in chars.iter().enumerate() {
            if *c == '\n' {
                line_starts.push(i + 1);
            }
        }
        Body { chars, line_starts }
    }

    fn pos(&self, i: usize) -> Pos {
        let line = match self.line_starts.binary_search(&i) {
            Ok(l) => l,
            Err(l) => l - 1,
        };
        (line + 1, i - self.line_starts[line] + 1)
    }

    fn at(&self, i: usize, s: &str) -> bool {
        (i..)
            .zip(s.chars())
            .all(|(j, c)| self.chars.get(j) == Some(&c))
    }

    /// The closer `c1 c2` of an `{{` or `{%` tag from `start`, outside
    /// string literals (the E0 quotes and escapes).
    fn close_quoted(&self, start: usize, c1: char) -> Option<usize> {
        let ch = &self.chars;
        let mut i = start;
        let mut quote: Option<char> = None;
        while i < ch.len() {
            let c = ch[i];
            match quote {
                Some(q) => {
                    if c == '\\' {
                        i += 2;
                        continue;
                    }
                    if c == q {
                        quote = None;
                    }
                }
                None => {
                    if c == '"' || c == '\'' {
                        quote = Some(c);
                    } else if c == c1 && ch.get(i + 1) == Some(&'}') {
                        return Some(i);
                    }
                }
            }
            i += 1;
        }
        None
    }

    fn close_plain(&self, start: usize, s: &str) -> Option<usize> {
        (start..self.chars.len()).find(|&i| self.at(i, s))
    }

    fn text(&self, a: usize, b: usize) -> String {
        self.chars[a..b].iter().collect()
    }
}

/// Split a tag's inner text into its whitespace-control markers and text.
fn markers(inner: &str) -> (bool, &str, bool) {
    let left = inner.starts_with('-');
    let s = if left { &inner[1..] } else { inner };
    let right = s.ends_with('-');
    let s = if right { &s[..s.len() - 1] } else { s };
    (left, s, right)
}

/// Where `{% endraw %}` (with optional markers and spaces) starts after
/// `from`: (start of `{%`, index after `%}`, left marker, right marker).
/// Linear: each `{%` is followed only over its own markers and spaces.
fn find_endraw(body: &Body, from: usize) -> Option<(usize, usize, bool, bool)> {
    let ch = &body.chars;
    let ws = |mut j: usize| {
        while j < ch.len() && ch[j].is_whitespace() {
            j += 1;
        }
        j
    };
    let mut i = from;
    while i + 1 < ch.len() {
        if !body.at(i, "{%") {
            i += 1;
            continue;
        }
        let open = i;
        let mut j = open + 2;
        let l = ch.get(j) == Some(&'-');
        if l {
            j += 1;
        }
        j = ws(j);
        if body.at(j, "endraw") {
            j = ws(j + "endraw".len());
            let r = ch.get(j) == Some(&'-');
            if r {
                j += 1;
            }
            if body.at(j, "%}") {
                return Some((open, j + 2, l, r));
            }
        }
        i = open + 2;
    }
    None
}

fn lex(body: &Body) -> Result<Vec<Tag>, TemplateError> {
    let ch = &body.chars;
    let mut tags: Vec<Tag> = Vec::new();
    let mut lit = String::new();
    let mut i = 0;
    let flush = |lit: &mut String, tags: &mut Vec<Tag>| {
        if !lit.is_empty() {
            tags.push(Tag {
                tok: Tok::Text(std::mem::take(lit)),
                trim_left: false,
                trim_right: false,
            });
        }
    };
    while i < ch.len() {
        // `\{{` is a literal `{{`, as in syntax 1.
        if ch[i] == '\\' && body.at(i + 1, "{{") {
            lit.push_str("{{");
            i += 3;
            continue;
        }
        if body.at(i, "{{") {
            let start = i + 2;
            let end = body.close_quoted(start, '}').ok_or_else(|| {
                TemplateError::new(
                    "template_syntax",
                    Some(body.pos(i)),
                    "`{{` has no closing `}}`",
                )
            })?;
            let inner = body.text(start, end);
            let (l, s, r) = markers(&inner);
            flush(&mut lit, &mut tags);
            tags.push(Tag {
                tok: Tok::Expr {
                    pos: body.pos(i),
                    text: s.to_string(),
                },
                trim_left: l,
                trim_right: r,
            });
            i = end + 2;
            continue;
        }
        if body.at(i, "{%") {
            let start = i + 2;
            let end = body.close_quoted(start, '%').ok_or_else(|| {
                TemplateError::new(
                    "template_syntax",
                    Some(body.pos(i)),
                    "`{%` has no closing `%}` (write {% raw %}{%{% endraw %} for a literal `{%`)",
                )
            })?;
            let inner = body.text(start, end);
            let (l, s, r) = markers(&inner);
            flush(&mut lit, &mut tags);
            if s.trim() == "raw" {
                let (eopen, eafter, el, er) = find_endraw(body, end + 2).ok_or_else(|| {
                    TemplateError::new(
                        "template_syntax",
                        Some(body.pos(i)),
                        "`{% raw %}` has no `{% endraw %}`",
                    )
                })?;
                let mut content = body.text(end + 2, eopen);
                if r {
                    content = content.trim_start().to_string();
                }
                if el {
                    content = content.trim_end().to_string();
                }
                // The raw tag trims the text before it; the endraw tag the
                // text after it. The content itself is text.
                tags.push(Tag {
                    tok: Tok::Text(String::new()),
                    trim_left: l,
                    trim_right: false,
                });
                tags.push(Tag {
                    tok: Tok::Raw(content),
                    trim_left: false,
                    trim_right: false,
                });
                tags.push(Tag {
                    tok: Tok::Text(String::new()),
                    trim_left: false,
                    trim_right: er,
                });
                i = eafter;
                continue;
            }
            tags.push(Tag {
                tok: Tok::Stmt {
                    pos: body.pos(i),
                    text: s.trim().to_string(),
                },
                trim_left: l,
                trim_right: r,
            });
            i = end + 2;
            continue;
        }
        if body.at(i, "{#") {
            let start = i + 2;
            let end = body.close_plain(start, "#}").ok_or_else(|| {
                TemplateError::new(
                    "template_syntax",
                    Some(body.pos(i)),
                    "`{#` has no closing `#}` (write {% raw %}{#{% endraw %} for a literal `{#`)",
                )
            })?;
            let inner = body.text(start, end);
            let (l, _, r) = markers(&inner);
            flush(&mut lit, &mut tags);
            tags.push(Tag {
                tok: Tok::Text(String::new()),
                trim_left: l,
                trim_right: r,
            });
            i = end + 2;
            continue;
        }
        lit.push(ch[i]);
        i += 1;
    }
    flush(&mut lit, &mut tags);
    apply_trims(&mut tags);
    Ok(tags)
}

/// Apply the `-` markers: a left marker removes the whitespace at the end
/// of the text before the tag, a right marker the whitespace at the start
/// of the text after it (Jinja's semantics, without trim_blocks).
///
/// Empty texts (comments, raw markers) are transparent. Two linear passes
/// (left markers forward, right markers backward) with a stack of the
/// tags that are not empty texts, so a long run of comments costs linear
/// time; trimming the end and the start of a text commute.
fn apply_trims(tags: &mut [Tag]) {
    let empty = |t: &Tag| matches!(&t.tok, Tok::Text(s) if s.is_empty());
    let mut live: Vec<usize> = Vec::new();
    for k in 0..tags.len() {
        if tags[k].trim_left {
            while let Some(&j) = live.last() {
                let Tok::Text(t) = &mut tags[j].tok else {
                    break;
                };
                let n = t.trim_end().len();
                t.truncate(n);
                if !t.is_empty() {
                    break;
                }
                live.pop();
            }
        }
        if !empty(&tags[k]) {
            live.push(k);
        }
    }
    live.clear();
    for k in (0..tags.len()).rev() {
        if tags[k].trim_right {
            while let Some(&j) = live.last() {
                let Tok::Text(t) = &mut tags[j].tok else {
                    break;
                };
                let s = t.trim_start().to_string();
                *t = s;
                if !t.is_empty() {
                    break;
                }
                live.pop();
            }
        }
        if !empty(&tags[k]) {
            live.push(k);
        }
    }
}

// ---------------------------------------------------------------------------
// Expressions: loop variables, filters
// ---------------------------------------------------------------------------

fn is_ident_start(c: char) -> bool {
    c.is_alphabetic() || c == '_'
}

fn is_ident_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_' || c == '.'
}

/// Rewrite the bound loop names of an expression text to their
/// template-local names (`v.x` -> `template.__v.x`). The scan follows the
/// E0 lexer: string literals (both quotes, backslash escapes), numbers,
/// names with their dots, the member dot after `]`, and a name directly
/// before `(` (a function). Refuses a written `template.__...`.
fn rewrite_loop_names(text: &str, bound: &[String], pos: Pos) -> Result<String, TemplateError> {
    let ch: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    let mut member_dot = false;
    while i < ch.len() {
        let c = ch[i];
        if c == '"' || c == '\'' {
            let q = c;
            out.push(c);
            i += 1;
            while i < ch.len() {
                let d = ch[i];
                out.push(d);
                i += 1;
                if d == '\\' {
                    if i < ch.len() {
                        out.push(ch[i]);
                        i += 1;
                    }
                    continue;
                }
                if d == q {
                    break;
                }
            }
            member_dot = false;
            continue;
        }
        if c.is_ascii_digit() {
            while i < ch.len()
                && (ch[i].is_ascii_digit() || matches!(ch[i], '.' | 'e' | 'E' | '+' | '-'))
            {
                out.push(ch[i]);
                i += 1;
            }
            member_dot = false;
            continue;
        }
        if is_ident_start(c) {
            let start = i;
            while i < ch.len() && is_ident_char(ch[i]) {
                i += 1;
            }
            let word: String = ch[start..i].iter().collect();
            let mut j = i;
            while j < ch.len() && ch[j].is_whitespace() {
                j += 1;
            }
            let call = ch.get(j) == Some(&'(') && !word.contains('.');
            let root = word.split('.').next().unwrap_or("");
            if let Some(rest) = word.strip_prefix("template.") {
                if rest.starts_with(LOOP_PREFIX) {
                    return Err(TemplateError::new(
                        "template_reserved_name",
                        Some(pos),
                        format!("template.{LOOP_PREFIX}* names are reserved for loop variables"),
                    ));
                }
            }
            if !member_dot && !call && bound.iter().any(|b| b == root) {
                out.push_str("template.");
                out.push_str(LOOP_PREFIX);
                out.push_str(&word);
            } else {
                out.push_str(&word);
            }
            member_dot = false;
            continue;
        }
        if c == '.' {
            member_dot =
                i > 0 && ch[i - 1] == ']' && ch.get(i + 1).is_some_and(|n| is_ident_start(*n));
            out.push(c);
            i += 1;
            continue;
        }
        member_dot = false;
        out.push(c);
        i += 1;
    }
    Ok(out)
}

/// Split at the top-level separator `sep` (`|` not part of `||`, or `,`),
/// outside string literals and brackets.
fn split_top(text: &str, sep: char) -> Vec<String> {
    let ch: Vec<char> = text.chars().collect();
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut depth: usize = 0;
    let mut i = 0;
    while i < ch.len() {
        let c = ch[i];
        if c == '"' || c == '\'' {
            let q = c;
            cur.push(c);
            i += 1;
            while i < ch.len() {
                let d = ch[i];
                cur.push(d);
                i += 1;
                if d == '\\' {
                    if i < ch.len() {
                        cur.push(ch[i]);
                        i += 1;
                    }
                    continue;
                }
                if d == q {
                    break;
                }
            }
            continue;
        }
        match c {
            '(' | '[' => depth += 1,
            ')' | ']' => depth = depth.saturating_sub(1),
            '|' if sep == '|' && ch.get(i + 1) == Some(&'|') => {
                cur.push_str("||");
                i += 2;
                continue;
            }
            _ => {}
        }
        if c == sep && depth == 0 {
            parts.push(std::mem::take(&mut cur));
        } else {
            cur.push(c);
        }
        i += 1;
    }
    parts.push(cur);
    parts
}

fn parse_e0(text: &str, bound: &[String], pos: Pos) -> Result<Expr, TemplateError> {
    if text.len() > crate::expressions::MAX_EXPR_LEN {
        return Err(TemplateError::expr(
            pos,
            ExprError(format!(
                "expression_too_long: expression is {} bytes, more than the {} byte limit",
                text.len(),
                crate::expressions::MAX_EXPR_LEN
            )),
        ));
    }
    let rewritten = rewrite_loop_names(text, bound, pos)?;
    let e = crate::expressions::parse_expr(&rewritten).map_err(|e| TemplateError::expr(pos, e))?;
    check_loop_fields(&e, pos)?;
    Ok(e)
}

/// `loop.<field>` must name one of [`LOOP_FIELDS`].
fn check_loop_fields(e: &Expr, pos: Pos) -> Result<(), TemplateError> {
    if let Expr::Path(root, acc) = e {
        if let Expr::TemplateVar(n) = root.as_ref() {
            if n == "__loop" {
                match acc.first() {
                    Some(crate::expressions::Accessor::Key(k))
                        if LOOP_FIELDS.contains(&k.as_str()) => {}
                    _ => {
                        return Err(TemplateError::new(
                            "template_syntax",
                            Some(pos),
                            format!("loop has only the fields {}", LOOP_FIELDS.join(", ")),
                        ))
                    }
                }
            }
        }
    }
    for c in e.children() {
        check_loop_fields(c, pos)?;
    }
    Ok(())
}

/// One `{{ }}`: `expr ( | filter [ ( args ) ] )*`.
fn parse_output(text: &str, bound: &[String], pos: Pos) -> Result<Node, TemplateError> {
    let parts = split_top(text, '|');
    if parts.len() - 1 > MAX_FILTERS {
        return Err(TemplateError::new(
            "template_syntax",
            Some(pos),
            format!("more than {MAX_FILTERS} filters in one expression"),
        ));
    }
    let mut expr = parse_e0(&parts[0], bound, pos)?;
    let mut rest: Vec<Filter> = Vec::new();
    for raw in &parts[1..] {
        let f = parse_filter(raw.trim(), bound, pos)?;
        if rest.is_empty() {
            // Fold a leading E0 filter into the expression.
            if f.kind == FilterKind::Default {
                expr = Expr::Coalesce(vec![expr, f.args[0].clone()]);
                continue;
            }
            if let Some(func) = f.kind.e0() {
                expr = Expr::Call(func, vec![expr]);
                continue;
            }
        }
        rest.push(f);
    }
    let cost = expr_cost(&expr);
    Ok(Node::Out {
        pos,
        expr,
        cost,
        rest,
    })
}

fn parse_filter(text: &str, bound: &[String], pos: Pos) -> Result<Filter, TemplateError> {
    let (name, args_text) = match text.find('(') {
        Some(k) => {
            let name = text[..k].trim();
            let tail = text[k + 1..].trim_end();
            let inner = tail.strip_suffix(')').ok_or_else(|| {
                TemplateError::new(
                    "template_syntax",
                    Some(pos),
                    format!("filter {name}: expected ) after the arguments"),
                )
            })?;
            (name, Some(inner))
        }
        None => (text, None),
    };
    let kind = FilterKind::from_name(name).ok_or_else(|| {
        TemplateError::new(
            "template_unknown_filter",
            Some(pos),
            format!(
                "{:?} is not a template filter (default, join, length, lower, upper, trim, \
                 indent, sort, items, keys, values, quote, string)",
                name
            ),
        )
    })?;
    let mut args = Vec::new();
    let mut first_kw: Option<Expr> = None;
    if let Some(inner) = args_text {
        if !inner.trim().is_empty() {
            for a in split_top(inner, ',') {
                let a = a.trim();
                if kind == FilterKind::Indent {
                    if let Some(v) = a.strip_prefix("first") {
                        let v = v.trim_start();
                        if let Some(v) = v.strip_prefix('=') {
                            if !v.starts_with('=') {
                                first_kw = Some(parse_e0(v.trim(), bound, pos)?);
                                continue;
                            }
                        }
                    }
                }
                if first_kw.is_some() {
                    return Err(TemplateError::new(
                        "template_syntax",
                        Some(pos),
                        "indent: a positional argument after first=",
                    ));
                }
                args.push(parse_e0(a, bound, pos)?);
            }
        }
    }
    if let Some(f) = first_kw {
        if args.len() != 1 {
            return Err(TemplateError::new(
                "template_syntax",
                Some(pos),
                "indent takes (width) or (width, first)",
            ));
        }
        args.push(f);
    }
    let (lo, hi) = kind.arity();
    if args.len() < lo || args.len() > hi {
        return Err(TemplateError::new(
            "template_syntax",
            Some(pos),
            format!(
                "filter {} takes {} argument(s), got {}",
                kind.name(),
                if lo == hi {
                    lo.to_string()
                } else {
                    format!("{lo} to {hi}")
                },
                args.len()
            ),
        ));
    }
    Ok(Filter { kind, args })
}

fn check_loop_name(name: &str, outer: &[String], pos: Pos) -> Result<(), TemplateError> {
    let ok = name
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        && !name.starts_with(LOOP_PREFIX);
    if !ok {
        return Err(TemplateError::new(
            "template_loop_variable",
            Some(pos),
            format!(
                "{:?} is not a loop variable name (ASCII letters, digits and _, not starting with a digit or {LOOP_PREFIX})",
                name
            ),
        ));
    }
    if RESERVED_NAMES.contains(&name) {
        return Err(TemplateError::new(
            "template_loop_variable",
            Some(pos),
            format!(
                "{name} is a namespace, keyword or function name and cannot be a loop variable"
            ),
        ));
    }
    if outer.iter().any(|o| o == name) {
        return Err(TemplateError::new(
            "template_loop_variable",
            Some(pos),
            format!("{name} is already bound by an enclosing for (shadowing is not allowed)"),
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Parsing the tags into a tree
// ---------------------------------------------------------------------------

enum Frame {
    If {
        branches: Vec<Branch>,
        /// (position of the else, body) once `else` was seen.
        otherwise: Option<Vec<Node>>,
        cur: Vec<Node>,
        cur_head: (Pos, Expr, usize),
    },
    For {
        pos: Pos,
        first: String,
        second: Option<String>,
        iter: Expr,
        cost: usize,
        uses_loop: bool,
        body: Option<Vec<Node>>,
        cur: Vec<Node>,
    },
}

/// Parse a `syntax: 2` body. Every syntax error is found here, at load.
pub(crate) fn parse(text: &str) -> Result<Template, TemplateError> {
    if text.len() > MAX_BODY_BYTES {
        return Err(TemplateError::new(
            "template_too_large",
            None,
            format!(
                "the template is {} bytes, more than the {} byte limit of syntax 2",
                text.len(),
                MAX_BODY_BYTES
            ),
        ));
    }
    let body = Body::new(text);
    let tags = lex(&body)?;
    let mut stack: Vec<Frame> = Vec::new();
    let mut top: Vec<Node> = Vec::new();
    let mut bound: Vec<String> = Vec::new();

    for tag in tags {
        match tag.tok {
            Tok::Text(t) | Tok::Raw(t) => {
                if !t.is_empty() {
                    cur_push(&mut stack, &mut top).push(Node::Text(t));
                }
            }
            Tok::Expr { pos, text } => {
                let n = parse_output(&text, &bound, pos)?;
                if let Node::Out { expr, rest, .. } = &n {
                    note_loop(&mut stack, expr);
                    for a in rest.iter().flat_map(|f| f.args.iter()) {
                        note_loop(&mut stack, a);
                    }
                }
                cur_push(&mut stack, &mut top).push(n);
            }
            Tok::Stmt { pos, text } => {
                let (kw, rest) = match text.find(char::is_whitespace) {
                    Some(k) => (&text[..k], text[k..].trim()),
                    None => (text.as_str(), ""),
                };
                let no_args = |what: &str| -> Result<(), TemplateError> {
                    if rest.is_empty() {
                        Ok(())
                    } else {
                        Err(TemplateError::new(
                            "template_syntax",
                            Some(pos),
                            format!("{what} takes nothing after it"),
                        ))
                    }
                };
                match kw {
                    "if" => {
                        if stack.len() >= MAX_BLOCK_DEPTH {
                            return Err(too_deep(pos));
                        }
                        let cond = parse_e0(need(rest, "if", pos)?, &bound, pos)?;
                        note_loop(&mut stack, &cond);
                        let cost = expr_cost(&cond);
                        stack.push(Frame::If {
                            branches: Vec::new(),
                            otherwise: None,
                            cur: Vec::new(),
                            cur_head: (pos, cond, cost),
                        });
                    }
                    "elif" => {
                        let cond = parse_e0(need(rest, "elif", pos)?, &bound, pos)?;
                        note_loop(&mut stack, &cond);
                        match stack.last_mut() {
                            Some(Frame::If {
                                branches,
                                otherwise: None,
                                cur,
                                cur_head,
                            }) => {
                                let cost = expr_cost(&cond);
                                let (hp, hc, hk) = std::mem::replace(cur_head, (pos, cond, cost));
                                branches.push(Branch {
                                    pos: hp,
                                    cond: hc,
                                    cost: hk,
                                    body: std::mem::take(cur),
                                });
                            }
                            _ => return Err(stray(pos, "elif")),
                        }
                    }
                    "else" => {
                        no_args("else")?;
                        match stack.last_mut() {
                            Some(Frame::If {
                                branches,
                                otherwise: otherwise @ None,
                                cur,
                                cur_head,
                            }) => {
                                branches.push(Branch {
                                    pos: cur_head.0,
                                    cond: cur_head.1.clone(),
                                    cost: cur_head.2,
                                    body: std::mem::take(cur),
                                });
                                *otherwise = Some(Vec::new());
                            }
                            Some(Frame::For {
                                body: body @ None,
                                cur,
                                second,
                                ..
                            }) => {
                                // The else body runs when the list is empty:
                                // the loop's names are out of scope there.
                                *body = Some(std::mem::take(cur));
                                unbind(&mut bound, second.is_some());
                            }
                            _ => return Err(stray(pos, "else")),
                        }
                    }
                    "endif" => {
                        no_args("endif")?;
                        match stack.pop() {
                            Some(Frame::If {
                                mut branches,
                                otherwise,
                                cur,
                                cur_head,
                            }) => {
                                let otherwise = match otherwise {
                                    Some(_) => cur,
                                    None => {
                                        branches.push(Branch {
                                            pos: cur_head.0,
                                            cond: cur_head.1,
                                            cost: cur_head.2,
                                            body: cur,
                                        });
                                        Vec::new()
                                    }
                                };
                                cur_push(&mut stack, &mut top).push(Node::If {
                                    branches,
                                    otherwise,
                                });
                            }
                            other => {
                                if let Some(f) = other {
                                    stack.push(f);
                                }
                                return Err(stray(pos, "endif"));
                            }
                        }
                    }
                    "for" => {
                        if stack.len() >= MAX_BLOCK_DEPTH {
                            return Err(too_deep(pos));
                        }
                        let (first, second, src) = parse_for_head(rest, &bound, pos)?;
                        let iter = parse_e0(src, &bound, pos)?;
                        note_loop(&mut stack, &iter);
                        let cost = expr_cost(&iter);
                        bound.push(first.clone());
                        if let Some(s) = &second {
                            bound.push(s.clone());
                        }
                        bound.push("loop".to_string());
                        stack.push(Frame::For {
                            pos,
                            first,
                            second,
                            iter,
                            cost,
                            uses_loop: false,
                            body: None,
                            cur: Vec::new(),
                        });
                    }
                    "endfor" => {
                        no_args("endfor")?;
                        match stack.pop() {
                            Some(Frame::For {
                                pos: fpos,
                                first,
                                second,
                                iter,
                                cost,
                                uses_loop,
                                body,
                                cur,
                            }) => {
                                let (body, otherwise) = match body {
                                    Some(b) => (b, cur),
                                    None => {
                                        unbind(&mut bound, second.is_some());
                                        (cur, Vec::new())
                                    }
                                };
                                cur_push(&mut stack, &mut top).push(Node::For {
                                    pos: fpos,
                                    first,
                                    second,
                                    iter,
                                    cost,
                                    uses_loop,
                                    body,
                                    otherwise,
                                });
                            }
                            other => {
                                if let Some(f) = other {
                                    stack.push(f);
                                }
                                return Err(stray(pos, "endfor"));
                            }
                        }
                    }
                    "endraw" => return Err(stray(pos, "endraw")),
                    k if UNSUPPORTED.contains(&k) => {
                        return Err(TemplateError::new(
                            "template_unsupported",
                            Some(pos),
                            format!(
                                "`{{% {k} %}}` is not supported: syntax 2 has if, elif, else, \
                                 for, raw and comments only (no include, import, extends, block, \
                                 macro, call, set, with or filter blocks)"
                            ),
                        ))
                    }
                    "" => {
                        return Err(TemplateError::new(
                            "template_syntax",
                            Some(pos),
                            "empty statement tag",
                        ))
                    }
                    k => {
                        return Err(TemplateError::new(
                            "template_syntax",
                            Some(pos),
                            format!("unknown statement {:?}", k),
                        ))
                    }
                }
            }
        }
    }
    if let Some(f) = stack.last() {
        let (what, pos) = match f {
            Frame::If { cur_head, .. } => ("if has no endif", cur_head.0),
            Frame::For { pos, .. } => ("for has no endfor", *pos),
        };
        return Err(TemplateError::new("template_syntax", Some(pos), what));
    }
    Ok(Template { nodes: top })
}

/// Whether an expression reads the innermost loop's `loop`.
fn reads_loop(e: &Expr) -> bool {
    matches!(e, Expr::TemplateVar(n) if n == "__loop") || e.children().into_iter().any(reads_loop)
}

/// Mark the innermost open loop as reading `loop` when `e` does.
fn note_loop(stack: &mut [Frame], e: &Expr) {
    if reads_loop(e) {
        if let Some(Frame::For { uses_loop, .. }) = stack
            .iter_mut()
            .rev()
            .find(|f| matches!(f, Frame::For { .. }))
        {
            *uses_loop = true;
        }
    }
}

/// Unbind a loop's `loop`, and its one or two names.
fn unbind(bound: &mut Vec<String>, two: bool) {
    bound.pop();
    if two {
        bound.pop();
    }
    bound.pop();
}

fn cur_push<'a>(stack: &'a mut [Frame], top: &'a mut Vec<Node>) -> &'a mut Vec<Node> {
    match stack.last_mut() {
        None => top,
        Some(Frame::If { cur, .. }) | Some(Frame::For { cur, .. }) => cur,
    }
}

fn need<'a>(rest: &'a str, what: &str, pos: Pos) -> Result<&'a str, TemplateError> {
    if rest.is_empty() {
        Err(TemplateError::new(
            "template_syntax",
            Some(pos),
            format!("{what} needs a condition"),
        ))
    } else {
        Ok(rest)
    }
}

fn stray(pos: Pos, what: &str) -> TemplateError {
    TemplateError::new(
        "template_syntax",
        Some(pos),
        format!("{what} without a matching opening block"),
    )
}

fn too_deep(pos: Pos) -> TemplateError {
    TemplateError::new(
        "template_too_deep",
        Some(pos),
        format!("if / for blocks nested more than {MAX_BLOCK_DEPTH} levels"),
    )
}

/// `x in expr` or `k, v in expr`.
fn parse_for_head<'a>(
    rest: &'a str,
    bound: &[String],
    pos: Pos,
) -> Result<(String, Option<String>, &'a str), TemplateError> {
    let bad = || {
        TemplateError::new(
            "template_syntax",
            Some(pos),
            "expected `for NAME in EXPR` or `for KEY, VALUE in EXPR`",
        )
    };
    // The names end at the first ` in `.
    let k = rest.find(" in ").ok_or_else(bad)?;
    let names = rest[..k].trim();
    let src = rest[k + 4..].trim();
    if src.is_empty() {
        return Err(bad());
    }
    let parts: Vec<&str> = names.split(',').map(str::trim).collect();
    let outer: Vec<String> = bound.iter().filter(|b| *b != "loop").cloned().collect();
    match parts.as_slice() {
        [a] => {
            check_loop_name(a, &outer, pos)?;
            Ok((a.to_string(), None, src))
        }
        [a, b] => {
            check_loop_name(a, &outer, pos)?;
            check_loop_name(b, &outer, pos)?;
            if a == b {
                return Err(TemplateError::new(
                    "template_loop_variable",
                    Some(pos),
                    "the two loop variables must differ",
                ));
            }
            Ok((a.to_string(), Some(b.to_string()), src))
        }
        _ => Err(bad()),
    }
}

// ---------------------------------------------------------------------------
// Rendering
// ---------------------------------------------------------------------------

/// The result of a rendering.
#[derive(Debug)]
pub(super) enum Rendered {
    /// The text, and whether any value read was sensitive.
    Text { text: String, sensitive: bool },
    /// A value read was Unknown: the rendering as a whole is Unknown.
    Unknown,
}

enum Flow {
    Go,
    Unknown,
}

struct Ctx<'s, 'a> {
    base: &'s Scope<'a>,
    tmap: BTreeMap<String, EvalVal>,
    out: String,
    sensitive: bool,
    fuel: usize,
    iterations: usize,
    start: Instant,
    limits: Limits,
}

/// The render limits (the defaults are the constants above; tests lower
/// them).
#[derive(Debug, Clone, Copy)]
pub(super) struct Limits {
    pub(super) fuel: usize,
    pub(super) iterations: usize,
    pub(super) output: usize,
    pub(super) time: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            fuel: MAX_FUEL,
            iterations: MAX_ITERATIONS,
            output: MAX_OUTPUT_BYTES,
            time: MAX_RENDER_TIME,
        }
    }
}

/// Render a parsed body. `scope` gives `vars`, `facts`, `registers` and
/// `item` (its `template` is ignored); `template` holds the evaluated
/// `with.vars` (template-local values). Deterministic for the same inputs
/// except for the wall-clock safety net.
pub(super) fn render(
    t: &Template,
    scope: &Scope,
    template: BTreeMap<String, EvalVal>,
    limits: Limits,
) -> Result<Rendered, TemplateError> {
    crate::expressions::with_eval_budget(|| {
        let mut cx = Ctx {
            base: scope,
            tmap: template,
            out: String::new(),
            sensitive: false,
            fuel: 0,
            iterations: 0,
            start: Instant::now(),
            limits,
        };
        match cx.nodes(&t.nodes)? {
            Flow::Go => Ok(Rendered::Text {
                text: std::mem::take(&mut cx.out),
                sensitive: cx.sensitive,
            }),
            Flow::Unknown => Ok(Rendered::Unknown),
        }
    })
}

impl Ctx<'_, '_> {
    fn charge(&mut self, n: usize, pos: Option<Pos>) -> Result<(), TemplateError> {
        let before = self.fuel;
        self.fuel = self.fuel.saturating_add(n);
        if self.fuel > self.limits.fuel {
            return Err(TemplateError::new(
                "template_fuel_exhausted",
                pos,
                format!(
                    "the rendering needs more than {} evaluation steps",
                    self.limits.fuel
                ),
            ));
        }
        if before / 1024 != self.fuel / 1024 && self.start.elapsed() > self.limits.time {
            return Err(TemplateError::new(
                "template_timeout",
                pos,
                format!(
                    "the rendering took more than {:?} (non-deterministic safety limit; the \
                     same input may pass on a faster controller)",
                    self.limits.time
                ),
            ));
        }
        Ok(())
    }

    fn eval(&mut self, e: &Expr, cost: usize, pos: Pos) -> Result<EvalVal, TemplateError> {
        self.charge(cost, Some(pos))?;
        let scope = Scope {
            vars: self.base.vars,
            absent_vars: self.base.absent_vars,
            facts: self.base.facts,
            registers: self.base.registers,
            resources: self.base.resources,
            item: self.base.item,
            result: None,
            template: Some(&self.tmap),
            unresolved: None,
        };
        let v = eval_expr(e, &scope).map_err(|err| TemplateError::expr(pos, err))?;
        self.sensitive |= v.sensitive;
        Ok(v)
    }

    fn output_limit(&self, pos: Pos) -> TemplateError {
        self.output_limit_at(Some(pos))
    }

    fn output_limit_at(&self, pos: Option<Pos>) -> TemplateError {
        TemplateError::new(
            "template_output_limit",
            pos,
            format!(
                "the rendered text would be larger than {} bytes",
                self.limits.output
            ),
        )
    }

    fn emit(&mut self, s: &str, pos: Option<Pos>) -> Result<(), TemplateError> {
        if self.out.len().saturating_add(s.len()) > self.limits.output {
            return Err(self.output_limit_at(pos));
        }
        self.out.push_str(s);
        Ok(())
    }

    fn nodes(&mut self, nodes: &[Node]) -> Result<Flow, TemplateError> {
        for n in nodes {
            if let Flow::Unknown = self.node(n)? {
                return Ok(Flow::Unknown);
            }
        }
        Ok(Flow::Go)
    }

    fn node(&mut self, n: &Node) -> Result<Flow, TemplateError> {
        match n {
            Node::Text(t) => {
                self.charge(1, None)?;
                self.emit(t, None)?;
                Ok(Flow::Go)
            }
            Node::Out {
                pos,
                expr,
                cost,
                rest,
            } => {
                self.charge(1, Some(*pos))?;
                let mut v = self.eval(expr, *cost, *pos)?;
                for f in rest {
                    if v.val.is_none() {
                        break;
                    }
                    v = self.filter(f, v, *pos)?;
                }
                let Some(val) = v.val else {
                    return Ok(Flow::Unknown);
                };
                match val.canonical_scalar_string() {
                    Some(s) => self.emit(&s, Some(*pos))?,
                    None => {
                        return Err(TemplateError::new(
                            "template_type_error",
                            Some(*pos),
                            format!(
                                "{{{{ }}}} must produce a scalar, got {} (use join(), a for loop \
                                 or a key)",
                                val.type_name()
                            ),
                        ))
                    }
                }
                Ok(Flow::Go)
            }
            Node::If {
                branches,
                otherwise,
            } => {
                self.charge(1, None)?;
                for b in branches {
                    let v = self.eval(&b.cond, b.cost, b.pos)?;
                    match v.val {
                        None => return Ok(Flow::Unknown),
                        Some(Value::Bool(true)) => return self.nodes(&b.body),
                        Some(Value::Bool(false)) => continue,
                        Some(other) => {
                            return Err(TemplateError::new(
                                "template_type_error",
                                Some(b.pos),
                                format!(
                                    "an if condition must be a boolean, got {} (there is no \
                                     implicit conversion; compare or use length())",
                                    other.type_name()
                                ),
                            ))
                        }
                    }
                }
                self.nodes(otherwise)
            }
            Node::For {
                pos,
                first,
                second,
                iter,
                cost,
                uses_loop,
                body,
                otherwise,
            } => {
                self.charge(1, Some(*pos))?;
                let v = self.eval(iter, *cost, *pos)?;
                let sens = v.sensitive;
                let items = match v.val {
                    None => return Ok(Flow::Unknown),
                    Some(Value::List(l)) => l,
                    Some(other) => {
                        return Err(TemplateError::new(
                            "template_type_error",
                            Some(*pos),
                            format!(
                                "for needs a list, got {} (iterate a map with items(m), keys(m) \
                                 or values(m))",
                                other.type_name()
                            ),
                        ))
                    }
                };
                if items.is_empty() {
                    return self.nodes(otherwise);
                }
                let len = items.len();
                let k1 = format!("{LOOP_PREFIX}{first}");
                let k2 = second.as_ref().map(|s| format!("{LOOP_PREFIX}{s}"));
                let kl = format!("{LOOP_PREFIX}loop");
                let saved_loop = self.tmap.remove(&kl);
                let mut flow = Flow::Go;
                for (i, el) in items.into_iter().enumerate() {
                    self.iterations += 1;
                    if self.iterations > self.limits.iterations {
                        return Err(TemplateError::new(
                            "template_iteration_limit",
                            Some(*pos),
                            format!(
                                "the rendering runs more than {} loop iterations",
                                self.limits.iterations
                            ),
                        ));
                    }
                    self.charge(1, Some(*pos))?;
                    match &k2 {
                        None => {
                            self.tmap.insert(k1.clone(), ev(el, sens));
                        }
                        Some(k2) => {
                            let (a, b) = pair(el, *pos)?;
                            self.tmap.insert(k1.clone(), ev(a, sens));
                            self.tmap.insert(k2.clone(), ev(b, sens));
                        }
                    }
                    if *uses_loop {
                        let mut lm = BTreeMap::new();
                        lm.insert("index".to_string(), Value::Int(i as i64 + 1));
                        lm.insert("index0".to_string(), Value::Int(i as i64));
                        lm.insert("first".to_string(), Value::Bool(i == 0));
                        lm.insert("last".to_string(), Value::Bool(i + 1 == len));
                        lm.insert("length".to_string(), Value::Int(len as i64));
                        // The position in a sensitive list is sensitive too.
                        self.tmap.insert(kl.clone(), ev(Value::Map(lm), sens));
                    }
                    flow = self.nodes(body)?;
                    if let Flow::Unknown = flow {
                        break;
                    }
                }
                self.tmap.remove(&k1);
                if let Some(k2) = &k2 {
                    self.tmap.remove(k2);
                }
                self.tmap.remove(&kl);
                if let Some(s) = saved_loop {
                    self.tmap.insert(kl, s);
                }
                Ok(flow)
            }
        }
    }

    /// Apply one filter that was not folded into the expression.
    fn filter(&mut self, f: &Filter, v: EvalVal, pos: Pos) -> Result<EvalVal, TemplateError> {
        self.charge(1, Some(pos))?;
        let mut args = Vec::with_capacity(f.args.len());
        for a in &f.args {
            let cost = expr_cost(a);
            let av = self.eval(a, cost, pos)?;
            if av.val.is_none() {
                return Ok(av);
            }
            args.push(av);
        }
        let sens = v.sensitive || args.iter().any(|a| a.sensitive);
        // E0 filters after a native one: the same E0 function, on the value.
        if f.kind == FilterKind::Default || f.kind.e0().is_some() {
            // Working keys that no loop variable (`__` + an ASCII
            // identifier) and no `with.vars` key can be: `|` is not an
            // identifier character, and the expression below is built
            // here, never parsed from the body (audit T1 L-1).
            let arg = Expr::TemplateVar(PIPE_KEY.to_string());
            let e = match f.kind.e0() {
                Some(func) => Expr::Call(func, vec![arg]),
                None => Expr::Coalesce(vec![arg, Expr::TemplateVar(PIPE_DEFAULT_KEY.into())]),
            };
            let saved = self.tmap.insert(PIPE_KEY.to_string(), v);
            let saved_default = match args.pop() {
                Some(d) => self.tmap.insert(PIPE_DEFAULT_KEY.to_string(), d),
                None => self.tmap.remove(PIPE_DEFAULT_KEY),
            };
            let r = self.eval(&e, 3, pos);
            self.tmap.remove(PIPE_KEY);
            self.tmap.remove(PIPE_DEFAULT_KEY);
            if let Some(s) = saved {
                self.tmap.insert(PIPE_KEY.to_string(), s);
            }
            if let Some(s) = saved_default {
                self.tmap.insert(PIPE_DEFAULT_KEY.to_string(), s);
            }
            return r;
        }
        let val = v.val.expect("checked by the caller");
        let terr = |what: String| TemplateError::new("template_type_error", Some(pos), what);
        let out = match f.kind {
            FilterKind::Join => {
                let sep = match args.first().and_then(|a| a.val.as_ref()) {
                    None => String::new(),
                    Some(Value::Str(s)) => s.clone(),
                    Some(o) => {
                        return Err(terr(format!(
                            "join() takes a string separator, got {}",
                            o.type_name()
                        )))
                    }
                };
                let Value::List(items) = &val else {
                    return Err(terr(format!(
                        "join() requires a list, got {}",
                        val.type_name()
                    )));
                };
                let mut parts = Vec::with_capacity(items.len());
                for it in items {
                    match it.canonical_scalar_string() {
                        Some(s) => parts.push(s),
                        None => {
                            return Err(terr(format!(
                                "join() requires a list of scalars, got an element of type {}",
                                it.type_name()
                            )))
                        }
                    }
                }
                self.charge(items.len(), Some(pos))?;
                // The length before the text is built (audit T1 L-2).
                let len = parts
                    .iter()
                    .fold(0usize, |n, p| n.saturating_add(p.len()))
                    .saturating_add(sep.len().saturating_mul(parts.len().saturating_sub(1)));
                if len > self.limits.output {
                    return Err(self.output_limit(pos));
                }
                Value::Str(parts.join(&sep))
            }
            FilterKind::Indent => {
                let width = match args.first().and_then(|a| a.val.as_ref()) {
                    Some(Value::Int(n)) if (0..=MAX_INDENT).contains(n) => *n as usize,
                    Some(Value::Int(_)) => {
                        return Err(terr(format!("indent() width must be 0 to {MAX_INDENT}")))
                    }
                    Some(o) => {
                        return Err(terr(format!(
                            "indent() width must be an integer, got {}",
                            o.type_name()
                        )))
                    }
                    None => unreachable!("arity checked at parse"),
                };
                let first = match args.get(1).and_then(|a| a.val.as_ref()) {
                    None => false,
                    Some(Value::Bool(b)) => *b,
                    Some(o) => {
                        return Err(terr(format!(
                            "indent() first must be a boolean, got {}",
                            o.type_name()
                        )))
                    }
                };
                let Value::Str(s) = &val else {
                    return Err(terr(format!(
                        "indent() requires a string, got {}",
                        val.type_name()
                    )));
                };
                // The length before the text is built (audit T1 L-2): every
                // non-blank line gets the pad, except the first unless
                // `first`.
                let padded = s
                    .split('\n')
                    .enumerate()
                    .filter(|(i, line)| (*i > 0 || first) && !(line.is_empty() || *line == "\r"))
                    .count();
                self.charge(s.len() / 64 + 1, Some(pos))?;
                if s.len().saturating_add(padded.saturating_mul(width)) > self.limits.output {
                    return Err(self.output_limit(pos));
                }
                let pad = " ".repeat(width);
                let mut res = String::with_capacity(s.len() + padded * width);
                for (i, line) in s.split('\n').enumerate() {
                    if i > 0 {
                        res.push('\n');
                    }
                    let blank = line.is_empty() || line == "\r";
                    if (i > 0 || first) && !blank {
                        res.push_str(&pad);
                    }
                    res.push_str(line);
                }
                debug_assert_eq!(res.len(), s.len() + padded * width);
                Value::Str(res)
            }
            FilterKind::Sort => {
                let Value::List(items) = val else {
                    return Err(terr(format!(
                        "sort() requires a list, got {}",
                        val.type_name()
                    )));
                };
                self.charge(items.len(), Some(pos))?;
                Value::List(sort_scalars(items).map_err(terr)?)
            }
            FilterKind::Quote => {
                let Value::Str(s) = &val else {
                    return Err(terr(format!(
                        "quote() requires a string, got {} (use string first)",
                        val.type_name()
                    )));
                };
                let mut q = String::with_capacity(s.len() + 2);
                q.push('"');
                for c in s.chars() {
                    if c == '\\' || c == '"' {
                        q.push('\\');
                    }
                    q.push(c);
                }
                q.push('"');
                Value::Str(q)
            }
            FilterKind::Str => match val.canonical_scalar_string() {
                Some(s) => Value::Str(s),
                None => {
                    return Err(terr(format!(
                        "string() requires a scalar, got {}",
                        val.type_name()
                    )))
                }
            },
            _ => unreachable!("E0 filters handled above"),
        };
        Ok(ev(out, sens))
    }
}

fn ev(v: Value, sensitive: bool) -> EvalVal {
    if sensitive {
        EvalVal::known_sensitive(v)
    } else {
        EvalVal::known(v)
    }
}

/// The two values of a `for k, v` element: an `items()` entry
/// (`{key, value}`) or a list of two.
fn pair(el: Value, pos: Pos) -> Result<(Value, Value), TemplateError> {
    match el {
        Value::Map(mut m) if m.len() == 2 && m.contains_key("key") && m.contains_key("value") => {
            let k = m.remove("key").expect("checked");
            let v = m.remove("value").expect("checked");
            Ok((k, v))
        }
        Value::List(l) if l.len() == 2 => {
            let mut it = l.into_iter();
            let a = it.next().expect("checked");
            let b = it.next().expect("checked");
            Ok((a, b))
        }
        other => Err(TemplateError::new(
            "template_type_error",
            Some(pos),
            format!(
                "for KEY, VALUE needs items(m) entries or lists of two, got {}",
                other.type_name()
            ),
        )),
    }
}

/// Sort a list of strings, or of numbers; anything else is an error.
fn sort_scalars(mut items: Vec<Value>) -> Result<Vec<Value>, String> {
    let all_str = items.iter().all(|v| matches!(v, Value::Str(_)));
    let all_num = items
        .iter()
        .all(|v| matches!(v, Value::Int(_) | Value::Float(_)));
    if all_str {
        items.sort_by(|a, b| match (a, b) {
            (Value::Str(x), Value::Str(y)) => x.cmp(y),
            _ => std::cmp::Ordering::Equal,
        });
        return Ok(items);
    }
    if all_num {
        let num = |v: &Value| match v {
            Value::Int(i) => *i as f64,
            Value::Float(f) => *f,
            _ => 0.0,
        };
        if items.iter().any(|v| num(v).is_nan()) {
            return Err("sort() cannot order NaN".to_string());
        }
        items.sort_by(|a, b| {
            num(a)
                .partial_cmp(&num(b))
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| match (a, b) {
                    (Value::Int(x), Value::Int(y)) => x.cmp(y),
                    _ => std::cmp::Ordering::Equal,
                })
        });
        return Ok(items);
    }
    Err("sort() requires a list of strings or a list of numbers".to_string())
}

#[cfg(test)]
#[path = "template2_tests.rs"]
mod tests;
