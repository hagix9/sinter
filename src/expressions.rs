use crate::value::{format_float, Value};
use std::borrow::Cow;
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};

/// Why a value is Unknown (DESIGN §7.7, §7.9). Unknown is never read as a
/// concrete value; the reason is for the record and messages only and never
/// changes a result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnknownReason {
    /// A register whose producer has not run (plan, audit).
    RegisterNotRun,
    /// A value known only once apply runs.
    ApplyTimeValue,
    /// A fact the target did not provide (F1).
    FactUnavailable { fact: String, cause: String },
    /// A probe that could not be taken (F3).
    ProbeUnavailable { probe: String, cause: String },
    /// A probe invalidated by an earlier change (F4).
    ProbeStale { probe: String },
    /// A fact invalidated by an earlier change of the resource `by` in this
    /// run (F4 §11.3; for example `facts.hostname` after a `hostname`
    /// resource changed it).
    FactStale { fact: String, by: String },
    /// A provider output not yet known (`<node>.<output>`).
    OutputUnknown { node: String },
    /// A field of a register's `observed` or `result` (v1.18.0 R1, design
    /// §13.4) that could not be taken: the observation failed, or the
    /// value is over the field limits (a string over 4 KiB, a list over
    /// 1,024 elements). Never truncated.
    RegisterFieldUnavailable,
}

impl UnknownReason {
    /// A stable code for records (`condition.reason`).
    pub fn code(&self) -> &'static str {
        match self {
            UnknownReason::RegisterNotRun => "register_not_run",
            UnknownReason::ApplyTimeValue => "apply_time_value",
            UnknownReason::FactUnavailable { .. } => "fact_unavailable",
            UnknownReason::ProbeUnavailable { .. } => "probe_unavailable",
            UnknownReason::ProbeStale { .. } => "probe_stale",
            UnknownReason::FactStale { .. } => "fact_stale",
            UnknownReason::OutputUnknown { .. } => "output_unknown",
            UnknownReason::RegisterFieldUnavailable => "register_field_unavailable",
        }
    }
}

/// The reason for an Unknown value and, when it is known, the producer after
/// which the value becomes known (a resource id or `<node>.<output>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnknownInfo {
    pub reason: UnknownReason,
    pub known_after: Option<String>,
}

/// A value seen by an expression: Known (`val` is `Some`) or Unknown (`val`
/// is `None`), and whether it is sensitive (DESIGN §31.3). An Absent value
/// (a missing map key or list index, §7.9) exists only inside the evaluator
/// and never leaves it as an `EvalVal`: reading it anywhere except
/// `defined(x)` and `x ?? y` is an error, so code that treats `val: None` as
/// Unknown can never mistake Absent for Unknown.
#[derive(Debug, Clone)]
pub struct EvalVal {
    pub val: Option<Value>,
    pub sensitive: bool,
    /// Why the value is Unknown, when that is recorded. `None` for a Known
    /// value and for an Unknown whose producer gave no reason.
    pub reason: Option<UnknownInfo>,
}

impl EvalVal {
    pub fn known(v: Value) -> Self {
        EvalVal {
            val: Some(v),
            sensitive: false,
            reason: None,
        }
    }
    pub fn known_sensitive(v: Value) -> Self {
        EvalVal {
            val: Some(v),
            sensitive: true,
            reason: None,
        }
    }
    pub fn unknown() -> Self {
        EvalVal {
            val: None,
            sensitive: false,
            reason: None,
        }
    }
    /// An Unknown value with its reason.
    pub fn unknown_because(reason: UnknownReason, known_after: Option<String>) -> Self {
        EvalVal {
            val: None,
            sensitive: false,
            reason: Some(UnknownInfo {
                reason,
                known_after,
            }),
        }
    }
    pub fn is_unknown(&self) -> bool {
        self.val.is_none()
    }
    pub fn mark_sensitive(mut self) -> Self {
        self.sensitive = true;
        self
    }
    fn unknown_from(reason: Option<UnknownInfo>, sensitive: bool) -> Self {
        EvalVal {
            val: None,
            sensitive,
            reason,
        }
    }
    fn with(v: Value, sensitive: bool) -> Self {
        EvalVal {
            val: Some(v),
            sensitive,
            reason: None,
        }
    }
}

/// Longest accepted expression text in bytes (one `when`, `changed_when` or
/// the inside of one `{{ ... }}`). Longer text is `expression_too_long`.
pub const MAX_EXPR_LEN: usize = 4096;

/// Deepest accepted syntactic nesting: parentheses, `!` and function
/// arguments together; also the longest reference chain (`.name` and `[ ]`
/// after the root). Deeper text is `expression_too_deep`. The parser counts
/// before it recurses, so neither parsing, evaluation nor dropping the tree
/// can exhaust the stack (Z-2).
pub const MAX_EXPR_DEPTH: usize = 32;

/// Most evaluation steps (node visits, plus one per element an `in` compares
/// or `keys`/`values`/`items` produces) of one evaluation of one expression.
/// More is the runtime error `evaluation_limit`.
pub const MAX_EVAL_STEPS: usize = 10_000;

/// The fields of `resources.<id>` (v1.18.0 W1, design §12.2): `status`
/// (`succeeded`, `failed`, `indeterminate`, `skipped`, `guard_satisfied`,
/// `blocked`), `changed` (a boolean) and `skipped_reason` (a string, or null
/// when the resource was not skipped). A value the run cannot know yet is
/// Unknown (never false).
pub const RESOURCE_FIELDS: &[&str] = &["status", "changed", "skipped_reason"];

/// What `resources.<id>.<field>` reads: per resource id, per field.
pub type ResourceViews = BTreeMap<String, BTreeMap<String, EvalVal>>;

/// What `registers.<name>.<field>` reads (v1.18.0 R1, design §13.2): per
/// register name, per field. The fields of `observed` and `result` are
/// named `observed.<field>` and `result.<field>`, so each field is Known or
/// Unknown on its own (plan knows `observed.*` and not `result.*`).
pub type RegisterViews = BTreeMap<String, BTreeMap<String, EvalVal>>;

/// The two register fields that hold the closed per-type fields
/// (`registers.<name>.observed.<field>`, `registers.<name>.result.<field>`).
pub const REGISTER_NAMESPACES: &[&str] = &["observed", "result"];

#[derive(Debug, Clone)]
pub struct ExprError(pub String);

impl ExprError {
    /// A safe structural category for this error, with no body-derived values.
    /// Used when the originating resource/data is sensitive (DESIGN §31).
    pub fn category(&self) -> &'static str {
        let m = self.0.as_str();
        // Messages that start with a stable code (E0, DESIGN §7.9).
        for (code, category) in [
            ("expression_too_long", "expression too long"),
            ("expression_too_deep", "expression too deep"),
            ("evaluation_limit", "evaluation limit"),
            ("missing_key", "missing key"),
            ("index_out_of_range", "index out of range"),
            ("absent_value", "absent value"),
            ("absent_unguarded", "absent value"),
            ("invalid_subscript", "invalid subscript"),
            ("invalid_version", "invalid version"),
            ("unknown_function", "unknown function"),
            ("reserved_namespace", "reserved namespace"),
            ("type_error", "type error"),
        ] {
            if m.starts_with(code) {
                return category;
            }
        }
        if m.contains("invalid number literal") || m.contains("invalid integer literal") {
            "invalid numeric literal"
        } else if m.contains("unterminated string") {
            "unterminated string"
        } else if m.contains("bare names are not allowed") {
            "unqualified reference"
        } else if m.contains("unexpected character") {
            "unexpected character"
        } else if m.contains("unexpected token") {
            "unexpected token"
        } else if m.contains("undefined variable") {
            "undefined variable"
        } else if m.contains("undefined register") {
            "undefined register"
        } else if m.contains("unknown command result field") {
            "unknown result field"
        } else if m.contains("not available in this context") {
            "value not available in this context"
        } else if m.contains("trailing tokens") {
            "trailing tokens"
        } else if m.contains("expected") {
            "parse error"
        } else if m.contains("type") {
            "type error"
        } else {
            "expression error"
        }
    }
}

impl std::fmt::Display for ExprError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

fn err<T>(msg: impl Into<String>) -> Result<T, ExprError> {
    Err(ExprError(msg.into()))
}

// ---------------------------------------------------------------------------
// AST
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub enum Expr {
    /// `a || b || ...`, evaluated left to right (DESIGN §7.7). N-ary so a long
    /// chain does not build a deep tree (Z-2).
    Or(Vec<Expr>),
    /// `a && b && ...`, evaluated left to right (DESIGN §7.7).
    And(Vec<Expr>),
    Not(Box<Expr>),
    Cmp(Box<Expr>, CmpOp, Box<Expr>),
    /// `x in y`, or `x not in y` when the flag is true (§7.9).
    In(Box<Expr>, Box<Expr>, bool),
    /// `x is null`, or `x is not null` when the flag is true.
    IsNull(Box<Expr>, bool),
    /// `x ?? y ?? ...`: the first operand that is neither Absent nor null.
    Coalesce(Vec<Expr>),
    /// One of the closed list of functions.
    Call(Func, Vec<Expr>),
    /// A reference root followed by `.name` / `[index]` accessors.
    Path(Box<Expr>, Vec<Accessor>),
    Var(String),
    Fact(Vec<String>),
    /// `probes.<name>.<field>` (v1.18.0 F3).
    Probe(String, String),
    /// `resources.<id>.<field>` (v1.18.0 W1, design §12.2): the result of
    /// a resource listed directly in `depends_on`. The field is one of
    /// [`RESOURCE_FIELDS`].
    Resource(String, String),
    Register(String, String),
    Item,
    ResultField(String),
    TemplateVar(String),
    Str(String),
    Int(i64),
    Float(f64),
    Bool(bool),
    Null,
}

/// One step into a structured value: `.name` / `["name"]` or `[0]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Accessor {
    Key(String),
    Index(usize),
}

/// The closed list of functions (§7.9). There are no user-defined functions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Func {
    Defined,
    Length,
    Lower,
    Upper,
    Trim,
    StartsWith,
    EndsWith,
    VersionCompare,
    Keys,
    Values,
    Items,
}

impl Func {
    fn from_name(name: &str) -> Option<Func> {
        Some(match name {
            "defined" => Func::Defined,
            "length" => Func::Length,
            "lower" => Func::Lower,
            "upper" => Func::Upper,
            "trim" => Func::Trim,
            "starts_with" => Func::StartsWith,
            "ends_with" => Func::EndsWith,
            "version_compare" => Func::VersionCompare,
            "keys" => Func::Keys,
            "values" => Func::Values,
            "items" => Func::Items,
            _ => return None,
        })
    }

    pub fn name(self) -> &'static str {
        match self {
            Func::Defined => "defined",
            Func::Length => "length",
            Func::Lower => "lower",
            Func::Upper => "upper",
            Func::Trim => "trim",
            Func::StartsWith => "starts_with",
            Func::EndsWith => "ends_with",
            Func::VersionCompare => "version_compare",
            Func::Keys => "keys",
            Func::Values => "values",
            Func::Items => "items",
        }
    }

    fn arity(self) -> usize {
        match self {
            Func::StartsWith | Func::EndsWith => 2,
            Func::VersionCompare => 3,
            _ => 1,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CmpOp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

impl Expr {
    /// The direct sub-expressions, for visitors that only need to reach
    /// every reference.
    pub fn children(&self) -> Vec<&Expr> {
        match self {
            Expr::Or(items) | Expr::And(items) | Expr::Coalesce(items) | Expr::Call(_, items) => {
                items.iter().collect()
            }
            Expr::Not(a) | Expr::IsNull(a, _) | Expr::Path(a, _) => vec![a],
            Expr::Cmp(a, _, b) | Expr::In(a, b, _) => vec![a, b],
            Expr::Var(_)
            | Expr::Fact(_)
            | Expr::Probe(..)
            | Expr::Resource(..)
            | Expr::Register(_, _)
            | Expr::Item
            | Expr::ResultField(_)
            | Expr::TemplateVar(_)
            | Expr::Str(_)
            | Expr::Int(_)
            | Expr::Float(_)
            | Expr::Bool(_)
            | Expr::Null => Vec::new(),
        }
    }

    /// Every `facts.<path>` this expression references (F4: the facts a
    /// resource reads). The tree is at most [`MAX_EXPR_DEPTH`] deep.
    pub fn fact_refs(&self, out: &mut BTreeSet<String>) {
        if let Expr::Fact(p) = self {
            out.insert(p.join("."));
        }
        for c in self.children() {
            c.fact_refs(out);
        }
    }

    /// Every `probes.<name>.<field>` this expression references, as
    /// `<name>.<field>` (v1.18.0 F3).
    pub fn probe_refs(&self, out: &mut BTreeSet<String>) {
        if let Expr::Probe(n, f) = self {
            out.insert(format!("{}.{}", n, f));
        }
        for c in self.children() {
            c.probe_refs(out);
        }
    }

    /// Every resource id this expression reads through
    /// `resources.<id>.<field>` (v1.18.0 W1). The tree is at most
    /// [`MAX_EXPR_DEPTH`] deep.
    pub fn resource_refs(&self, out: &mut BTreeSet<String>) {
        if let Expr::Resource(id, _) = self {
            out.insert(id.clone());
        }
        for c in self.children() {
            c.resource_refs(out);
        }
    }

    /// The `(name, field)` of every `registers.<name>.<field>` this
    /// expression reads (v1.18.0 R1); `observed.<f>` and `result.<f>` are
    /// one field each.
    pub fn register_field_refs(&self, out: &mut BTreeSet<(String, String)>) {
        if let Expr::Register(n, f) = self {
            out.insert((n.clone(), f.clone()));
        }
        for c in self.children() {
            c.register_field_refs(out);
        }
    }

    /// The names this expression reads, for the record of a condition
    /// (v1.18.0 W1, design §12.3): `vars.<name>`, `facts.<path>`,
    /// `probes.<name>.<field>`, `registers.<name>.<field>`,
    /// `resources.<id>.<field>`, `item`, `result.<field>`,
    /// `template.<name>` — the root of each reference, never an accessor or
    /// a value.
    pub fn input_names(&self, out: &mut BTreeSet<String>) {
        match self {
            Expr::Var(n) => {
                out.insert(format!("vars.{}", n));
            }
            Expr::Fact(p) => {
                out.insert(format!("facts.{}", p.join(".")));
            }
            Expr::Probe(n, f) => {
                out.insert(format!("probes.{}.{}", n, f));
            }
            Expr::Register(n, f) => {
                out.insert(format!("registers.{}.{}", n, f));
            }
            Expr::Resource(id, f) => {
                out.insert(format!("resources.{}.{}", id, f));
            }
            Expr::Item => {
                out.insert("item".to_string());
            }
            Expr::ResultField(f) => {
                out.insert(format!("result.{}", f));
            }
            Expr::TemplateVar(n) => {
                out.insert(format!("template.{}", n));
            }
            _ => {}
        }
        for c in self.children() {
            c.input_names(out);
        }
    }

    fn is_reference(&self) -> bool {
        matches!(
            self,
            Expr::Path(..)
                | Expr::Var(_)
                | Expr::Fact(_)
                | Expr::Probe(..)
                | Expr::Resource(..)
                | Expr::Register(..)
                | Expr::Item
                | Expr::ResultField(_)
                | Expr::TemplateVar(_)
        )
    }
}

// ---------------------------------------------------------------------------
// Lexer
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Ident(String),
    Str(String),
    Int(i64),
    Float(f64),
    True,
    False,
    Null,
    And,
    Or,
    Not,
    EqEq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    LParen,
    RParen,
    LBracket,
    RBracket,
    /// `.` directly after `]` (a member access after a subscript).
    Dot,
    Comma,
    /// `??`
    Coalesce,
    End,
}

struct Lexer<'a> {
    chars: Vec<char>,
    pos: usize,
    _src: &'a str,
    /// Open parentheses not yet closed, and the current run of `!`. A cheap
    /// early stop for deep text; the parser's depth count is authoritative.
    paren_depth: usize,
    not_run: usize,
}

impl<'a> Lexer<'a> {
    fn new(src: &'a str) -> Self {
        Lexer {
            chars: src.chars().collect(),
            pos: 0,
            _src: src,
            paren_depth: 0,
            not_run: 0,
        }
    }

    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    fn next(&mut self) -> Option<char> {
        let c = self.peek();
        if c.is_some() {
            self.pos += 1;
        }
        c
    }

    fn skip_ws(&mut self) {
        while let Some(c) = self.peek() {
            if c.is_whitespace() {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn token(&mut self) -> Result<Tok, ExprError> {
        let t = self.raw_token()?;
        match t {
            Tok::LParen => self.paren_depth += 1,
            Tok::RParen => self.paren_depth = self.paren_depth.saturating_sub(1),
            _ => {}
        }
        if t == Tok::Not {
            self.not_run += 1;
        } else {
            self.not_run = 0;
        }
        if self.paren_depth > MAX_EXPR_DEPTH || self.not_run > MAX_EXPR_DEPTH {
            return err(too_deep());
        }
        Ok(t)
    }

    fn raw_token(&mut self) -> Result<Tok, ExprError> {
        let before_ws = self.pos;
        self.skip_ws();
        let c = match self.peek() {
            None => return Ok(Tok::End),
            Some(c) => c,
        };
        match c {
            '(' => {
                self.pos += 1;
                return Ok(Tok::LParen);
            }
            ')' => {
                self.pos += 1;
                return Ok(Tok::RParen);
            }
            '[' => {
                self.pos += 1;
                return Ok(Tok::LBracket);
            }
            ']' => {
                self.pos += 1;
                return Ok(Tok::RBracket);
            }
            ',' => {
                self.pos += 1;
                return Ok(Tok::Comma);
            }
            '?' => {
                self.pos += 1;
                if self.next() == Some('?') {
                    return Ok(Tok::Coalesce);
                }
                return err("expected ??");
            }
            // A member access after a subscript: `]` then `.name`, with no
            // space on either side of the dot. (After a name the dots are
            // part of the name token, as before.)
            '.' if self.pos == before_ws
                && self.pos > 0
                && self.chars[self.pos - 1] == ']'
                && self
                    .chars
                    .get(self.pos + 1)
                    .is_some_and(|n| n.is_alphabetic() || *n == '_') =>
            {
                self.pos += 1;
                return Ok(Tok::Dot);
            }
            '&' => {
                self.pos += 1;
                if self.next() == Some('&') {
                    return Ok(Tok::And);
                }
                return err("expected &&");
            }
            '|' => {
                self.pos += 1;
                if self.next() == Some('|') {
                    return Ok(Tok::Or);
                }
                return err("expected ||");
            }
            '!' => {
                self.pos += 1;
                if self.peek() == Some('=') {
                    self.pos += 1;
                    return Ok(Tok::Ne);
                }
                return Ok(Tok::Not);
            }
            '=' => {
                self.pos += 1;
                if self.next() == Some('=') {
                    return Ok(Tok::EqEq);
                }
                return err("expected ==");
            }
            '<' => {
                self.pos += 1;
                if self.peek() == Some('=') {
                    self.pos += 1;
                    return Ok(Tok::Le);
                }
                return Ok(Tok::Lt);
            }
            '>' => {
                self.pos += 1;
                if self.peek() == Some('=') {
                    self.pos += 1;
                    return Ok(Tok::Ge);
                }
                return Ok(Tok::Gt);
            }
            '"' | '\'' => return self.lex_string(c),
            _ => {}
        }
        if c.is_ascii_digit() {
            return self.lex_number();
        }
        if c.is_alphabetic() || c == '_' {
            return self.lex_ident();
        }
        err(format!("unexpected character in expression: {:?}", c))
    }

    fn lex_string(&mut self, quote: char) -> Result<Tok, ExprError> {
        self.pos += 1;
        let mut s = String::new();
        loop {
            match self.next() {
                None => return err("unterminated string literal"),
                Some('\\') => {
                    let esc = self
                        .next()
                        .ok_or_else(|| ExprError("unterminated escape".into()))?;
                    match esc {
                        'n' => s.push('\n'),
                        't' => s.push('\t'),
                        'r' => s.push('\r'),
                        '\\' => s.push('\\'),
                        '"' => s.push('"'),
                        '\'' => s.push('\''),
                        other => {
                            s.push('\\');
                            s.push(other);
                        }
                    }
                }
                Some(c) if c == quote => break,
                Some(c) => s.push(c),
            }
        }
        Ok(Tok::Str(s))
    }

    fn lex_number(&mut self) -> Result<Tok, ExprError> {
        let start = self.pos;
        while let Some(c) = self.peek() {
            if c.is_ascii_digit() || c == '.' || c == 'e' || c == 'E' || c == '+' || c == '-' {
                self.pos += 1;
            } else {
                break;
            }
        }
        let raw: String = self.chars[start..self.pos].iter().collect();
        if raw.contains('.') || raw.contains('e') || raw.contains('E') {
            raw.parse::<f64>()
                .map(Tok::Float)
                .map_err(|_| ExprError(format!("invalid number literal: {}", raw)))
        } else {
            raw.parse::<i64>()
                .map(Tok::Int)
                .map_err(|_| ExprError(format!("invalid integer literal: {}", raw)))
        }
    }

    fn lex_ident(&mut self) -> Result<Tok, ExprError> {
        let start = self.pos;
        while let Some(c) = self.peek() {
            if c.is_alphanumeric() || c == '_' || c == '.' {
                self.pos += 1;
            } else {
                break;
            }
        }
        let raw: String = self.chars[start..self.pos].iter().collect();
        match raw.as_str() {
            "true" => Ok(Tok::True),
            "false" => Ok(Tok::False),
            "null" => Ok(Tok::Null),
            _ => Ok(Tok::Ident(raw)),
        }
    }
}

// ---------------------------------------------------------------------------
// Parser
// ---------------------------------------------------------------------------

fn too_deep() -> String {
    format!(
        "expression_too_deep: nesting of parentheses, `!`, function arguments and \
         references exceeds {} levels",
        MAX_EXPR_DEPTH
    )
}

pub fn parse_expr(src: &str) -> Result<Expr, ExprError> {
    if src.len() > MAX_EXPR_LEN {
        return err(format!(
            "expression_too_long: expression is {} bytes, more than the {} byte limit",
            src.len(),
            MAX_EXPR_LEN
        ));
    }
    let mut lx = Lexer::new(src);
    let mut toks = Vec::new();
    loop {
        let t = lx.token()?;
        let end = t == Tok::End;
        toks.push(t);
        if end {
            break;
        }
    }
    let mut p = P {
        toks,
        pos: 0,
        depth: 0,
    };
    let e = p.parse_or()?;
    if p.peek() != &Tok::End {
        return err("trailing tokens in expression");
    }
    // Type errors that the text alone shows (literal operands of the E0
    // operators and functions) are load-time errors (§7.9).
    check_static_types(&e, &|_| None)?;
    Ok(e)
}

struct P {
    toks: Vec<Tok>,
    pos: usize,
    /// Current syntactic nesting depth (see [`MAX_EXPR_DEPTH`]).
    depth: usize,
}

fn is_word(t: &Tok, w: &str) -> bool {
    matches!(t, Tok::Ident(s) if s == w)
}

impl P {
    fn peek(&self) -> &Tok {
        self.toks.get(self.pos).unwrap_or(&Tok::End)
    }
    fn peek2(&self) -> &Tok {
        self.toks.get(self.pos + 1).unwrap_or(&Tok::End)
    }
    fn bump(&mut self) -> Tok {
        let t = self.toks.get(self.pos).cloned().unwrap_or(Tok::End);
        self.pos += 1;
        t
    }

    /// Enter one nesting level; refuses before recursing past the limit.
    fn enter(&mut self) -> Result<(), ExprError> {
        if self.depth >= MAX_EXPR_DEPTH {
            return err(too_deep());
        }
        self.depth += 1;
        Ok(())
    }

    fn leave(&mut self) {
        self.depth -= 1;
    }

    fn parse_or(&mut self) -> Result<Expr, ExprError> {
        let first = self.parse_and()?;
        if self.peek() != &Tok::Or {
            return Ok(first);
        }
        let mut items = vec![first];
        while self.peek() == &Tok::Or {
            self.bump();
            items.push(self.parse_and()?);
        }
        Ok(Expr::Or(items))
    }

    fn parse_and(&mut self) -> Result<Expr, ExprError> {
        let first = self.parse_not()?;
        if self.peek() != &Tok::And {
            return Ok(first);
        }
        let mut items = vec![first];
        while self.peek() == &Tok::And {
            self.bump();
            items.push(self.parse_not()?);
        }
        Ok(Expr::And(items))
    }

    fn parse_not(&mut self) -> Result<Expr, ExprError> {
        if self.peek() == &Tok::Not {
            self.bump();
            self.enter()?;
            let inner = self.parse_not()?;
            self.leave();
            return Ok(Expr::Not(Box::new(inner)));
        }
        self.parse_cmp()
    }

    /// A comparison, `in` / `not in`, or `is [not] null`; none of them chain.
    fn parse_cmp(&mut self) -> Result<Expr, ExprError> {
        let left = self.parse_coalesce()?;
        let op = match self.peek() {
            Tok::EqEq => CmpOp::Eq,
            Tok::Ne => CmpOp::Ne,
            Tok::Lt => CmpOp::Lt,
            Tok::Le => CmpOp::Le,
            Tok::Gt => CmpOp::Gt,
            Tok::Ge => CmpOp::Ge,
            t if is_word(t, "in") => {
                self.bump();
                let right = self.parse_coalesce()?;
                return Ok(Expr::In(Box::new(left), Box::new(right), false));
            }
            t if is_word(t, "not") && is_word(self.peek2(), "in") => {
                self.bump();
                self.bump();
                let right = self.parse_coalesce()?;
                return Ok(Expr::In(Box::new(left), Box::new(right), true));
            }
            t if is_word(t, "is") => {
                self.bump();
                let negated = is_word(self.peek(), "not");
                if negated {
                    self.bump();
                }
                if self.bump() != Tok::Null {
                    return err("expected null after `is` / `is not`");
                }
                return Ok(Expr::IsNull(Box::new(left), negated));
            }
            _ => return Ok(left),
        };
        self.bump();
        let right = self.parse_coalesce()?;
        Ok(Expr::Cmp(Box::new(left), op, Box::new(right)))
    }

    fn parse_coalesce(&mut self) -> Result<Expr, ExprError> {
        let first = self.parse_primary()?;
        if self.peek() != &Tok::Coalesce {
            return Ok(first);
        }
        let mut items = vec![first];
        while self.peek() == &Tok::Coalesce {
            self.bump();
            items.push(self.parse_primary()?);
        }
        Ok(Expr::Coalesce(items))
    }

    fn parse_primary(&mut self) -> Result<Expr, ExprError> {
        match self.bump() {
            Tok::LParen => {
                self.enter()?;
                let e = self.parse_or()?;
                self.leave();
                if self.bump() != Tok::RParen {
                    return err("expected )");
                }
                Ok(e)
            }
            Tok::Str(s) => Ok(Expr::Str(s)),
            Tok::Int(i) => Ok(Expr::Int(i)),
            Tok::Float(f) => Ok(Expr::Float(f)),
            Tok::True => Ok(Expr::Bool(true)),
            Tok::False => Ok(Expr::Bool(false)),
            Tok::Null => Ok(Expr::Null),
            Tok::Ident(name) if self.peek() == &Tok::LParen && !name.contains('.') => {
                self.parse_call(&name)
            }
            Tok::Ident(name) => self.parse_ref(&name),
            other => err(format!("unexpected token in expression: {:?}", other)),
        }
    }

    fn parse_call(&mut self, name: &str) -> Result<Expr, ExprError> {
        let Some(func) = Func::from_name(name) else {
            return err(format!(
                "unknown_function: {}() is not a Sinter expression function",
                name
            ));
        };
        self.bump(); // (
        self.enter()?;
        let mut args = Vec::new();
        if self.peek() != &Tok::RParen {
            loop {
                args.push(self.parse_or()?);
                if self.peek() == &Tok::Comma {
                    self.bump();
                    continue;
                }
                break;
            }
        }
        self.leave();
        if self.bump() != Tok::RParen {
            return err(format!("expected ) after the arguments of {}()", name));
        }
        if args.len() != func.arity() {
            return err(format!(
                "type_error: {}() takes {} argument(s), got {}",
                name,
                func.arity(),
                args.len()
            ));
        }
        if func == Func::Defined && !args[0].is_reference() {
            return err("type_error: defined() takes a reference such as vars.name or item.key");
        }
        if func == Func::VersionCompare {
            match &args[1] {
                Expr::Str(op) if version_op(op).is_some() => {}
                _ => {
                    return err(
                        "type_error: the second argument of version_compare() must be one of \
                         the string literals \"<\", \"<=\", \"==\", \"!=\", \">=\", \">\"",
                    )
                }
            }
        }
        Ok(Expr::Call(func, args))
    }

    /// A reference: a root name (`vars.<name>`, `facts.<path>`,
    /// `registers.<name>.<field>`, `result.<field>`, `template.<name>`,
    /// `item`) and then `.name` / `[index]` accessors.
    fn parse_ref(&mut self, name: &str) -> Result<Expr, ExprError> {
        let parts: Vec<&str> = name.split('.').collect();
        if parts.iter().any(|p| p.is_empty()) {
            return err(format!("invalid reference: {}", name));
        }
        // The root and the name, then at most MAX_EXPR_DEPTH keys.
        if parts.len() > MAX_EXPR_DEPTH + 2 {
            return err(too_deep());
        }
        let keys = |rest: &[&str]| -> Vec<Accessor> {
            rest.iter().map(|k| Accessor::Key(k.to_string())).collect()
        };
        let (root, mut path) = match parts[0] {
            "item" => (Expr::Item, keys(&parts[1..])),
            "vars" if parts.len() >= 2 => (Expr::Var(parts[1].to_string()), keys(&parts[2..])),
            "vars" => return err(format!("invalid variable reference: {}", name)),
            // Facts keep their dotted path; accessors may follow it.
            "facts" => (
                Expr::Fact(parts[1..].iter().map(|s| s.to_string()).collect()),
                Vec::new(),
            ),
            // v1.18.0 R1: `registers.<name>.observed.<field>` and
            // `registers.<name>.result.<field>` name one field each
            // (`observed.<field>`); `observed` and `result` alone are not
            // values.
            "registers" if parts.len() >= 3 && REGISTER_NAMESPACES.contains(&parts[2]) => {
                if parts.len() >= 4 {
                    (
                        Expr::Register(parts[1].to_string(), format!("{}.{}", parts[2], parts[3])),
                        keys(&parts[4..]),
                    )
                } else {
                    match (self.peek(), self.peek2()) {
                        (Tok::LBracket, Tok::Str(field))
                            if self.toks.get(self.pos + 2) == Some(&Tok::RBracket) =>
                        {
                            let field = format!("{}.{}", parts[2], field);
                            self.pos += 3;
                            (Expr::Register(parts[1].to_string(), field), Vec::new())
                        }
                        _ => {
                            return err(format!(
                                "invalid register reference: {} (use registers.<name>.{}.<field>)",
                                name, parts[2]
                            ))
                        }
                    }
                }
            }
            "registers" if parts.len() >= 3 => (
                Expr::Register(parts[1].to_string(), parts[2].to_string()),
                keys(&parts[3..]),
            ),
            // `registers.<name>["field"]` is `registers.<name>.field`.
            "registers" if parts.len() == 2 => match (self.peek(), self.peek2()) {
                (Tok::LBracket, Tok::Str(field))
                    if self.toks.get(self.pos + 2) == Some(&Tok::RBracket) =>
                {
                    let field = field.clone();
                    self.pos += 3;
                    (Expr::Register(parts[1].to_string(), field), Vec::new())
                }
                _ => return err(format!("invalid register reference: {}", name)),
            },
            "registers" => return err(format!("invalid register reference: {}", name)),
            "result" if parts.len() >= 2 => {
                (Expr::ResultField(parts[1].to_string()), keys(&parts[2..]))
            }
            "result" => return err(format!("invalid result reference: {}", name)),
            "template" if parts.len() >= 2 => {
                (Expr::TemplateVar(parts[1].to_string()), keys(&parts[2..]))
            }
            "template" => return err(format!("invalid template reference: {}", name)),
            // v1.18.0 F3: `probes.<name>.<field>`, then accessors (for
            // example `probes.m.options[0]`). Whether the probe is declared
            // and has the field is checked when the model is loaded.
            "probes" if parts.len() >= 3 => (
                Expr::Probe(parts[1].to_string(), parts[2].to_string()),
                keys(&parts[3..]),
            ),
            "probes" => {
                return err(format!(
                    "invalid probe reference: {} (use probes.<name>.<field>)",
                    name
                ))
            }
            // v1.18.0 W1 (design §12.2): `resources.<id>.<field>` or
            // `resources.<id>["field"]`, a closed set of fields and nothing
            // after the field (each is a scalar). Whether `<id>` is a direct
            // dependency is checked when the model is loaded.
            "resources" if parts.len() == 3 || parts.len() == 2 => {
                let field = if parts.len() == 3 {
                    parts[2].to_string()
                } else {
                    match (self.peek(), self.peek2()) {
                        (Tok::LBracket, Tok::Str(field))
                            if self.toks.get(self.pos + 2) == Some(&Tok::RBracket) =>
                        {
                            let field = field.clone();
                            self.pos += 3;
                            field
                        }
                        _ => {
                            return err(format!(
                                "invalid resource reference: {} (use resources.<id>.<field>)",
                                name
                            ))
                        }
                    }
                };
                if !RESOURCE_FIELDS.contains(&field.as_str()) {
                    return err(format!(
                        "unknown_field: resources.<id> has the fields {}, not {:?}",
                        RESOURCE_FIELDS.join(", "),
                        field
                    ));
                }
                if matches!(self.peek(), Tok::LBracket | Tok::Dot) {
                    return err(format!(
                        "type_error: resources.<id>.{} is a scalar and has no fields or elements",
                        field
                    ));
                }
                return Ok(Expr::Resource(parts[1].to_string(), field));
            }
            "resources" => {
                return err(format!(
                    "invalid resource reference: {} (use resources.<id>.<field>)",
                    name
                ))
            }
            "outputs" => {
                return err(format!(
                    "reserved_namespace: {}.* is reserved and not available in this version",
                    parts[0]
                ))
            }
            _ => {
                return err(format!(
                    "bare names are not allowed; use an explicit namespace: {}",
                    name
                ))
            }
        };
        let base_len = match &root {
            Expr::Fact(p) => p.len(),
            _ => 0,
        };
        loop {
            match self.peek() {
                Tok::LBracket => {
                    self.bump();
                    let acc =
                        match self.bump() {
                            Tok::Int(i) if i >= 0 => Accessor::Index(i as usize),
                            Tok::Str(s) => Accessor::Key(s),
                            _ => return err(
                                "invalid_subscript: a subscript must be a non-negative integer \
                                 literal or a string literal",
                            ),
                        };
                    if self.bump() != Tok::RBracket {
                        return err("invalid_subscript: expected ] after the subscript");
                    }
                    path.push(acc);
                }
                Tok::Dot => {
                    self.bump();
                    match self.bump() {
                        Tok::Ident(n) => {
                            let segs: Vec<&str> = n.split('.').collect();
                            if segs.iter().any(|s| s.is_empty()) {
                                return err(format!("invalid reference: .{}", n));
                            }
                            path.extend(segs.iter().map(|s| Accessor::Key(s.to_string())));
                        }
                        _ => return err("expected a name after ."),
                    }
                }
                _ => break,
            }
            if base_len + path.len() > MAX_EXPR_DEPTH {
                return err(too_deep());
            }
        }
        if base_len + path.len() > MAX_EXPR_DEPTH {
            return err(too_deep());
        }
        if path.is_empty() {
            Ok(root)
        } else {
            Ok(Expr::Path(Box::new(root), path))
        }
    }
}

fn version_op(op: &str) -> Option<CmpOp> {
    Some(match op {
        "<" => CmpOp::Lt,
        "<=" => CmpOp::Le,
        "==" => CmpOp::Eq,
        "!=" => CmpOp::Ne,
        ">=" => CmpOp::Ge,
        ">" => CmpOp::Gt,
        _ => return None,
    })
}

/// The type an expression is known to have before evaluation, when the text
/// (and the declared variable types) show it.
fn static_type(e: &Expr, var_type: &dyn Fn(&str) -> Option<&'static str>) -> Option<&'static str> {
    match e {
        Expr::Str(_) => Some("string"),
        Expr::Int(_) => Some("integer"),
        Expr::Float(_) => Some("float"),
        Expr::Bool(_) => Some("boolean"),
        Expr::Null => Some("null"),
        Expr::Var(name) => var_type(name),
        // v1.18.0 W1: `skipped_reason` is a string or null.
        Expr::Resource(_, f) if f == "status" => Some("string"),
        Expr::Resource(_, f) if f == "changed" => Some("boolean"),
        Expr::Call(f, _) => match f {
            Func::Length => Some("integer"),
            Func::Lower | Func::Upper | Func::Trim => Some("string"),
            Func::Keys | Func::Values | Func::Items => Some("list"),
            Func::Defined | Func::StartsWith | Func::EndsWith | Func::VersionCompare => None,
        },
        _ => None,
    }
}

/// Type errors of the E0 operators and functions that are visible before
/// evaluation: from literal operands and, when `var_type` gives it, from the
/// declared type of a whole variable (`vars.<name>` without accessors; a
/// variables file may replace a value only by one of the same type, §19.5).
/// The pre-E0 operators (`==`, `<`, `&&`, `!` ...) keep their run-time
/// checks, so a recipe that loads today still loads (§7.9). A value whose
/// type is not known statically is checked when it is evaluated.
/// The first reference to a declared `optional` variable (v1.18.0 V2) that
/// nothing guards against its being Absent, or `None`. Decided from the text
/// alone (design §6.3): a reference is guarded when it is
///
/// - inside `defined(...)`;
/// - a reference operand of `??` other than the last (`vars.x ?? d`,
///   `vars.x.k ?? d`);
/// - in a later operand of `&&` after an operand `defined(<a reference to the
///   same variable>)`, or of `||` after `!defined(...)` of it (both short
///   circuit before the reference is read).
///
/// Anything else is unguarded and refused at load (`absent_unguarded`), even
/// when a run happens to give the variable a value. A missing key of a map
/// value (an optional field) is not decided here: reading it unguarded is
/// the runtime error `missing_key`.
pub fn unguarded_optional_ref(e: &Expr, optional: &dyn Fn(&str) -> bool) -> Option<String> {
    let mut guarded = Vec::new();
    unguarded_in(e, optional, &mut guarded)
}

/// The variable a reference reads, when it is rooted at `vars.<name>`.
fn var_root(e: &Expr) -> Option<&str> {
    match e {
        Expr::Var(n) => Some(n),
        Expr::Path(root, _) => var_root(root),
        _ => None,
    }
}

fn defined_var(e: &Expr) -> Option<&str> {
    match e {
        Expr::Call(Func::Defined, args) => args.first().and_then(var_root),
        _ => None,
    }
}

fn unguarded_in(
    e: &Expr,
    optional: &dyn Fn(&str) -> bool,
    guarded: &mut Vec<String>,
) -> Option<String> {
    match e {
        Expr::Var(n) => (optional(n) && !guarded.iter().any(|g| g == n)).then(|| n.clone()),
        Expr::Call(Func::Defined, _) => None,
        Expr::Coalesce(items) => {
            let last = items.len().saturating_sub(1);
            for (i, item) in items.iter().enumerate() {
                if i < last && var_root(item).is_some() {
                    // Only the root may be Absent-guarded; an index inside
                    // the reference is a literal, so nothing else is read.
                    continue;
                }
                if let Some(n) = unguarded_in(item, optional, guarded) {
                    return Some(n);
                }
            }
            None
        }
        Expr::And(items) | Expr::Or(items) => {
            let is_and = matches!(e, Expr::And(_));
            let depth = guarded.len();
            let mut found = None;
            for item in items {
                if let Some(n) = unguarded_in(item, optional, guarded) {
                    found = Some(n);
                    break;
                }
                let guard = if is_and {
                    defined_var(item)
                } else {
                    match item {
                        Expr::Not(inner) => defined_var(inner),
                        _ => None,
                    }
                };
                if let Some(g) = guard {
                    guarded.push(g.to_string());
                }
            }
            guarded.truncate(depth);
            found
        }
        _ => {
            for c in e.children() {
                if let Some(n) = unguarded_in(c, optional, guarded) {
                    return Some(n);
                }
            }
            None
        }
    }
}

/// The type of a condition operand when the text shows it: [`static_type`],
/// and `boolean` for the operators and functions that always give one.
fn condition_type(
    e: &Expr,
    var_type: &dyn Fn(&str) -> Option<&'static str>,
) -> Option<&'static str> {
    match e {
        Expr::Or(_) | Expr::And(_) | Expr::Not(_) | Expr::Cmp(..) | Expr::In(..) => Some("boolean"),
        Expr::IsNull(..) => Some("boolean"),
        Expr::Call(Func::Defined | Func::StartsWith | Func::EndsWith | Func::VersionCompare, _) => {
            Some("boolean")
        }
        _ => static_type(e, var_type),
    }
}

/// Whether `==` / `!=` between values of these two types is defined
/// ([`Value::eq_value`]): null with null, booleans, strings, and numbers
/// (integer and float). Anything else is a run-time error.
fn eq_defined(a: &str, b: &str) -> bool {
    let num = |t: &str| t == "integer" || t == "float";
    (a == b && matches!(a, "null" | "boolean" | "string")) || (num(a) && num(b))
}

/// Whether `<`, `<=`, `>`, `>=` between these types is defined: numbers, or
/// strings.
fn ord_defined(a: &str, b: &str) -> bool {
    let num = |t: &str| t == "integer" || t == "float";
    (num(a) && num(b)) || (a == "string" && b == "string")
}

/// v1.18.0 W1 (design §12.4, OD-W3): the type errors of a `when` that are
/// visible before evaluation, refused when the recipe is loaded instead of
/// when the condition is evaluated: [`check_static_types`], and also
///
/// - a comparison whose two operands have known types it does not compare
///   (`vars.port == "x"` with an integer `port`, `vars.list == 1`,
///   `"a" < 1`, `vars.s == null` with a string `s`);
/// - an operand of `&&`, `||` or `!` whose known type is not boolean
///   (there is no truthiness, DESIGN §7.5);
/// - a condition whose known type is not boolean (`when: vars.name`).
///
/// A type is known from literals, declared variable types, the results of
/// functions and `resources.<id>.status` / `.changed`; anything else
/// (facts, probes, registers, `item`, accessors into a value) is checked when
/// it is evaluated, as before. Only `when` uses this check: every other
/// place keeps the pre-W1 rules.
pub fn check_condition_types(
    e: &Expr,
    var_type: &dyn Fn(&str) -> Option<&'static str>,
) -> Result<(), ExprError> {
    check_static_types(e, var_type)?;
    if let Some(t) = condition_type(e, var_type) {
        if t != "boolean" {
            return err(format!(
                "type_error: a condition must be a boolean, got {}",
                t
            ));
        }
    }
    condition_operands(e, var_type)
}

fn condition_operands(
    e: &Expr,
    var_type: &dyn Fn(&str) -> Option<&'static str>,
) -> Result<(), ExprError> {
    let ty = |x: &Expr| condition_type(x, var_type);
    match e {
        Expr::Cmp(a, op, b) => {
            if let (Some(l), Some(r)) = (ty(a), ty(b)) {
                let ok = match op {
                    CmpOp::Eq | CmpOp::Ne => eq_defined(l, r),
                    _ => ord_defined(l, r),
                };
                if !ok {
                    return err(match op {
                        CmpOp::Eq | CmpOp::Ne => {
                            format!("type_error: cannot compare {} and {}", l, r)
                        }
                        _ => format!("type_error: ordering is not defined for {} and {}", l, r),
                    });
                }
            }
        }
        Expr::And(items) | Expr::Or(items) => {
            for i in items {
                if let Some(t) = ty(i) {
                    if t != "boolean" {
                        return err(format!(
                            "type_error: an operand of && or || must be a boolean, got {}",
                            t
                        ));
                    }
                }
            }
        }
        Expr::Not(a) => {
            if let Some(t) = ty(a) {
                if t != "boolean" {
                    return err(format!("type_error: ! needs a boolean, got {}", t));
                }
            }
        }
        _ => {}
    }
    for c in e.children() {
        condition_operands(c, var_type)?;
    }
    Ok(())
}

pub fn check_static_types(
    e: &Expr,
    var_type: &dyn Fn(&str) -> Option<&'static str>,
) -> Result<(), ExprError> {
    let ty = |x: &Expr| static_type(x, var_type);
    match e {
        Expr::In(x, y, _) => match (ty(x), ty(y)) {
            (_, Some("list")) | (_, None) => {}
            (Some(l), Some("map")) if l != "string" => {
                return err(format!(
                    "type_error: `in` a map tests a string key, got {}",
                    l
                ))
            }
            (Some(l), Some("string")) if l != "string" => {
                return err(format!(
                    "type_error: `in` a string tests a substring, got {}",
                    l
                ))
            }
            (_, Some("map")) | (_, Some("string")) => {}
            (_, Some(r)) => {
                return err(format!(
                    "type_error: the right side of `in` must be a list, map or string, got {}",
                    r
                ))
            }
        },
        Expr::Call(f, args) => {
            let want: &[&str] = match f {
                Func::Length => &["list", "map", "string"],
                Func::Lower | Func::Upper | Func::Trim | Func::StartsWith | Func::EndsWith => {
                    &["string"]
                }
                Func::Keys | Func::Values | Func::Items => &["map"],
                Func::VersionCompare => &["string"],
                Func::Defined => &[],
            };
            if !want.is_empty() {
                for (i, a) in args.iter().enumerate() {
                    if *f == Func::VersionCompare && i == 1 {
                        continue;
                    }
                    if let Some(t) = ty(a) {
                        if !want.contains(&t) {
                            return err(format!(
                                "type_error: {}() requires {}, got {}",
                                f.name(),
                                want.join(" or "),
                                t
                            ));
                        }
                    }
                }
            }
        }
        _ => {}
    }
    for c in e.children() {
        check_static_types(c, var_type)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Scope
// ---------------------------------------------------------------------------

pub struct Scope<'a> {
    pub vars: Option<&'a BTreeMap<String, EvalVal>>,
    /// Declared `optional` variables without a value (v1.18.0 V2): reading
    /// one is Absent, not an undefined name.
    pub absent_vars: Option<&'a BTreeSet<String>>,
    pub facts: Option<&'a crate::facts::Facts>,
    pub registers: Option<&'a RegisterViews>,
    /// The results of the resources processed so far in this run, by id and
    /// field (v1.18.0 W1). `None`: not available here (static contexts,
    /// approval paths).
    pub resources: Option<&'a ResourceViews>,
    pub item: Option<&'a EvalVal>,
    pub result: Option<&'a BTreeMap<String, EvalVal>>,
    pub template: Option<&'a BTreeMap<String, EvalVal>>,
    /// v1.20.0 (D-01): evaluation before anything is contacted. `Some`: what
    /// only a run knows (facts, probes, registers, resource results, command
    /// results, and the variables when `vars` is `None`) reads as Unknown
    /// instead of an error, and the cell is set when that happens, so the
    /// caller can tell a failure that holds in every run from one that a
    /// run-time value may avoid. `None` in every run.
    pub unresolved: Option<&'a Cell<bool>>,
}

impl<'a> Scope<'a> {
    pub fn empty() -> Self {
        Scope {
            vars: None,
            absent_vars: None,
            facts: None,
            registers: None,
            resources: None,
            item: None,
            result: None,
            template: None,
            unresolved: None,
        }
    }

    pub fn static_scope(vars: &'a BTreeMap<String, EvalVal>, item: Option<&'a EvalVal>) -> Self {
        Scope {
            vars: Some(vars),
            absent_vars: None,
            facts: None,
            registers: None,
            resources: None,
            item,
            result: None,
            template: None,
            unresolved: None,
        }
    }

    /// This scope with the Absent optional variables of a model (v1.18.0 V2).
    pub fn with_absent(mut self, absent: &'a BTreeSet<String>) -> Self {
        self.absent_vars = Some(absent);
        self
    }
}

// ---------------------------------------------------------------------------
// Evaluator
// ---------------------------------------------------------------------------

/// Why a value is Absent. Only the evaluator sees it (§7.9).
#[derive(Debug, Clone)]
enum AbsentWhat {
    MissingKey(String),
    IndexOutOfRange {
        index: usize,
        len: usize,
    },
    /// `vars.environment` of a run without `--env` (v1.18.0 V1, OD-V9).
    NoEnvironment,
    /// A declared `optional` variable no layer gave a value (v1.18.0 V2).
    OptionalUnset(String),
}

/// A value inside the evaluator: like [`EvalVal`], but a value read from the
/// scope is borrowed, not copied, so a reference costs the same whatever the
/// size of the value it names (M-1). Work that does grow with the size of a
/// value (comparing, scanning, building or copying out) is charged to the
/// total evaluation budget ([`MAX_TOTAL_EVAL_WORK`]).
struct IV<'a> {
    val: Option<Cow<'a, Value>>,
    sensitive: bool,
    reason: Option<UnknownInfo>,
}

impl<'a> IV<'a> {
    fn owned(v: Value, sensitive: bool) -> Self {
        IV {
            val: Some(Cow::Owned(v)),
            sensitive,
            reason: None,
        }
    }
    fn unknown_from(reason: Option<UnknownInfo>, sensitive: bool) -> Self {
        IV {
            val: None,
            sensitive,
            reason,
        }
    }
    fn borrow_ev(ev: &'a EvalVal) -> Self {
        IV {
            val: ev.val.as_ref().map(Cow::Borrowed),
            sensitive: ev.sensitive,
            reason: ev.reason.clone(),
        }
    }
    fn from_ev(ev: EvalVal) -> Self {
        IV {
            val: ev.val.map(Cow::Owned),
            sensitive: ev.sensitive,
            reason: ev.reason,
        }
    }
}

/// An evaluation result inside the evaluator: a value (Known or Unknown) or
/// Absent. Absent is turned into an error everywhere except `defined()` and
/// `??`, and never leaves the evaluator.
enum Out<'a> {
    V(IV<'a>),
    Absent { what: AbsentWhat, sensitive: bool },
}

fn absent_error(what: &AbsentWhat, sensitive: bool) -> ExprError {
    ExprError(match (what, sensitive) {
        (AbsentWhat::MissingKey(_), true) => {
            "missing_key: a sensitive map has no such key (key redacted); test it with `in` or \
             give a default with `??`"
                .to_string()
        }
        (AbsentWhat::MissingKey(k), false) => format!(
            "missing_key: the map has no key {:?}; test it with `in` or give a default with `??`",
            k
        ),
        (AbsentWhat::IndexOutOfRange { .. }, true) => {
            "index_out_of_range: index past the end of a sensitive list (redacted); test it with \
             length() or give a default with `??`"
                .to_string()
        }
        (AbsentWhat::IndexOutOfRange { index, len }, false) => format!(
            "index_out_of_range: index {} of a list of {} element(s); test it with length() or \
             give a default with `??`",
            index, len
        ),
        (AbsentWhat::OptionalUnset(name), _) => format!(
            "absent_unguarded: vars.{name} is absent: the variable is optional and no layer \
             gives it a value; guard it with defined(vars.{name}) or give a default with `??`"
        ),
        (AbsentWhat::NoEnvironment, _) => {
            "absent_unguarded: vars.environment is absent: this run names no environment \
             (--env); guard it with defined(vars.environment) or give a default with `??`"
                .to_string()
        }
    })
}

// ---------------------------------------------------------------------------
// Total evaluation budget (M-1)
// ---------------------------------------------------------------------------

/// Most evaluation work of one load of a recipe, or of one run (plan, apply,
/// audit) on one host, in work units: one per evaluation step, plus one per
/// value node and one per 8 bytes of string that an evaluation compares,
/// scans, builds or copies out. More is the error `evaluation_limit`. The
/// per-expression step limit ([`MAX_EVAL_STEPS`]) bounds one expression;
/// this bounds the sum over every expression of the load or run, so many
/// small expressions over a large value cannot add up to unbounded work.
pub const MAX_TOTAL_EVAL_WORK: usize = 20_000_000;

thread_local! {
    /// Remaining work units of the innermost open budget on this thread.
    static TOTAL_WORK: Cell<Option<usize>> = const { Cell::new(None) };
}

/// Run `f` under one total evaluation budget ([`MAX_TOTAL_EVAL_WORK`]).
/// Nested calls share the outermost budget. The loader and the engine open
/// one per load and per run; every public evaluation function opens one
/// when none is open, so no evaluation runs without a budget.
pub fn with_eval_budget<R>(f: impl FnOnce() -> R) -> R {
    with_eval_budget_of(MAX_TOTAL_EVAL_WORK, f)
}

fn with_eval_budget_of<R>(limit: usize, f: impl FnOnce() -> R) -> R {
    struct Close;
    impl Drop for Close {
        fn drop(&mut self) {
            TOTAL_WORK.with(|t| t.set(None));
        }
    }
    if TOTAL_WORK.with(|t| t.get().is_some()) {
        return f();
    }
    TOTAL_WORK.with(|t| t.set(Some(limit)));
    let _close = Close;
    f()
}

/// Run `f` under a total evaluation budget of its own, leaving an enclosing
/// one untouched (v1.20.0): the check of the values known before anything is
/// contacted never uses up what the load itself may spend, so a recipe that
/// loaded before still does.
/// `work` is the size of it; what is left is returned with the result,
/// `None` when `f` needed more than that (exactly all of it is enough).
pub(crate) fn with_own_eval_budget<R>(work: usize, f: impl FnOnce() -> R) -> (R, Option<usize>) {
    struct Restore(Option<usize>);
    impl Drop for Restore {
        fn drop(&mut self) {
            TOTAL_WORK.with(|t| t.set(self.0));
        }
    }
    // One unit more than allowed: it is left exactly when `f` stayed within.
    let _restore = Restore(TOTAL_WORK.with(|t| t.replace(Some(work.saturating_add(1)))));
    let out = f();
    (out, remaining_work().checked_sub(1))
}

/// Charge `n` units to the open budget. Once it is exhausted every later
/// charge in the same budget fails too.
fn charge_total(n: usize) -> Result<(), ExprError> {
    TOTAL_WORK.with(|t| match t.get() {
        Some(rem) if rem >= n => {
            t.set(Some(rem - n));
            Ok(())
        }
        Some(_) => {
            t.set(Some(0));
            err(
                "evaluation_limit: the total evaluation work of this load or run is exhausted \
                 (many expressions over large values)",
            )
        }
        // Every entry point opens a budget before it evaluates.
        None => err("evaluation_limit: evaluation outside an evaluation budget"),
    })
}

/// The work units of handling `v` once: one per node, one per 8 bytes of
/// string. Counting stops once it passes `cap`, so measuring a value costs
/// no more than the budget that is left.
/// The result never understates the work done to compute it: a container
/// whose children alone would pass `cap` is not walked at all (each child
/// is at least one unit), so measuring costs at most about `cap` units.
fn value_work(v: &Value, cap: usize) -> usize {
    let mut total = 0usize;
    let mut stack: Vec<&Value> = vec![v];
    while let Some(v) = stack.pop() {
        total = total.saturating_add(1);
        match v {
            Value::Str(s) => total = total.saturating_add(s.len() / 8),
            Value::List(l) => {
                if total.saturating_add(l.len()) > cap {
                    return total.saturating_add(l.len());
                }
                stack.extend(l.iter());
            }
            Value::Map(m) => {
                if total.saturating_add(m.len()) > cap {
                    return total.saturating_add(m.len());
                }
                for (k, x) in m {
                    total = total.saturating_add(k.len() / 8);
                    stack.push(x);
                }
            }
            _ => {}
        }
        if total > cap {
            break;
        }
    }
    total
}

/// Whether the open total budget is used up (v1.18.0 W1): every later
/// evaluation of the same load or run fails, so a plan stops instead of
/// recording one error per resource (OD-W2 covers one expression's error).
pub fn total_budget_exhausted() -> bool {
    TOTAL_WORK.with(|t| t.get() == Some(0))
}

/// Work units left in the open budget (0 when none is open).
fn remaining_work() -> usize {
    TOTAL_WORK.with(|t| t.get()).unwrap_or(0)
}

/// Charge the work of handling `v` once.
fn charge_value(v: &Value) -> Result<(), ExprError> {
    charge_total(value_work(v, remaining_work()))
}

/// Turn an evaluator value into an [`EvalVal`]; a borrowed value is copied
/// out, and that copy is charged.
fn into_eval_val(v: IV<'_>) -> Result<EvalVal, ExprError> {
    let val = match v.val {
        None => None,
        Some(Cow::Owned(x)) => Some(x),
        Some(Cow::Borrowed(x)) => {
            charge_value(x)?;
            Some(x.clone())
        }
    };
    Ok(EvalVal {
        val,
        sensitive: v.sensitive,
        reason: v.reason,
    })
}

struct Ctx<'s, 'a> {
    scope: &'s Scope<'a>,
    steps: Cell<usize>,
    max_steps: usize,
}

impl<'a> Ctx<'_, 'a> {
    fn step(&self, n: usize) -> Result<(), ExprError> {
        let s = self.steps.get().saturating_add(n);
        self.steps.set(s);
        if s > self.max_steps {
            return err(format!(
                "evaluation_limit: the expression needs more than {} evaluation steps",
                self.max_steps
            ));
        }
        charge_total(n)
    }

    /// Evaluate to a value; Absent is an error here.
    fn val(&self, e: &Expr) -> Result<IV<'a>, ExprError> {
        match self.out(e)? {
            Out::V(v) => Ok(v),
            Out::Absent { what, sensitive } => Err(absent_error(&what, sensitive)),
        }
    }

    /// Whether `e` reads something this evaluation may leave Unknown
    /// ([`Scope::unresolved`]); the read is recorded.
    fn reads_unresolved(&self, e: &Expr) -> bool {
        let Some(seen) = self.scope.unresolved else {
            return false;
        };
        let unresolved = match e {
            Expr::Var(_) => self.scope.vars.is_none(),
            Expr::Fact(_) | Expr::Probe(..) => self.scope.facts.is_none(),
            Expr::Register(..) => self.scope.registers.is_none(),
            Expr::Resource(..) => self.scope.resources.is_none(),
            Expr::ResultField(_) => self.scope.result.is_none(),
            Expr::TemplateVar(_) => self.scope.template.is_none(),
            _ => false,
        };
        if unresolved {
            seen.set(true);
        }
        unresolved
    }

    fn out(&self, e: &Expr) -> Result<Out<'a>, ExprError> {
        self.step(1)?;
        if self.reads_unresolved(e) {
            return Ok(Out::V(IV::unknown_from(None, false)));
        }
        Ok(Out::V(match e {
            Expr::Or(items) => self.logic(items, LogicOp::Or)?,
            Expr::And(items) => self.logic(items, LogicOp::And)?,
            Expr::Not(a) => {
                let v = self.val(a)?;
                match v.val.as_deref() {
                    None => v,
                    Some(Value::Bool(b)) => IV::owned(Value::Bool(!b), v.sensitive),
                    Some(other) => {
                        return err(format!(
                            "operator ! requires boolean, got {}",
                            other.type_name()
                        ))
                    }
                }
            }
            Expr::Cmp(a, op, b) => {
                let va = self.val(a)?;
                let vb = self.val(b)?;
                let sensitive = va.sensitive || vb.sensitive;
                match (va.val, vb.val) {
                    (None, _) => IV::unknown_from(va.reason, sensitive),
                    (_, None) => IV::unknown_from(vb.reason, sensitive),
                    (Some(x), Some(y)) => {
                        // Only scalars compare (anything else is an error
                        // first); a string comparison is charged by length.
                        let r = compare(&x, *op, &y)?;
                        charge_value(&x)?;
                        charge_value(&y)?;
                        IV::owned(Value::Bool(r), sensitive)
                    }
                }
            }
            Expr::In(x, y, negated) => self.in_op(x, y, *negated)?,
            Expr::IsNull(x, negated) => {
                let v = self.val(x)?;
                match v.val.as_deref() {
                    None => v,
                    Some(inner) => {
                        let is_null = matches!(inner, Value::Null);
                        IV::owned(Value::Bool(is_null != *negated), v.sensitive)
                    }
                }
            }
            Expr::Coalesce(items) => return self.coalesce(items),
            Expr::Call(f, args) => return self.call(*f, args),
            Expr::Path(root, path) => return self.path(root, path),
            Expr::Var(name) => {
                let vars = match self.scope.vars {
                    Some(v) => v,
                    None => {
                        return err(format!(
                            "vars are not available in this context (vars.{})",
                            name
                        ))
                    }
                };
                match vars.get(name) {
                    Some(v) => IV::borrow_ev(v),
                    // The built-in `vars.environment` without an environment
                    // is Absent, not an undefined name (OD-V9): no recipe can
                    // declare it, so it is never a typo.
                    None if name == crate::varsresolve::RESERVED_ENVIRONMENT => {
                        return Ok(Out::Absent {
                            what: AbsentWhat::NoEnvironment,
                            sensitive: false,
                        })
                    }
                    // A declared optional variable without a value (V2).
                    None if self.scope.absent_vars.is_some_and(|a| a.contains(name)) => {
                        return Ok(Out::Absent {
                            what: AbsentWhat::OptionalUnset(name.clone()),
                            sensitive: false,
                        })
                    }
                    None => return err(format!("undefined variable: vars.{}", name)),
                }
            }
            Expr::Fact(path) => {
                let facts =
                    match self.scope.facts {
                        Some(f) => f,
                        None => return err(
                            "facts may not be used to form static identifiers or in this context"
                                .to_string(),
                        ),
                    };
                IV::from_ev(facts.lookup(path)?)
            }
            Expr::Probe(name, field) => {
                let facts =
                    match self.scope.facts {
                        Some(f) => f,
                        None => return err(
                            "probes may not be used to form static identifiers or in this context"
                                .to_string(),
                        ),
                    };
                IV::from_ev(facts.probes.lookup(name, field)?)
            }
            Expr::Resource(id, field) => {
                let views = match self.scope.resources {
                    Some(r) => r,
                    None => {
                        return err(format!(
                            "resources are not available in this context (resources.{}.{})",
                            id, field
                        ))
                    }
                };
                match views.get(id).and_then(|m| m.get(field)) {
                    Some(v) => IV::borrow_ev(v),
                    None => {
                        return err(format!(
                            "resources.{}.{} is not available: the resource has not been processed",
                            id, field
                        ))
                    }
                }
            }
            Expr::Register(name, field) => {
                let regs = match self.scope.registers {
                    Some(r) => r,
                    None => {
                        return err(format!(
                            "registers are not available in this context (registers.{}.{})",
                            name, field
                        ))
                    }
                };
                match regs.get(name) {
                    Some(v) => register_field(v, name, field)?,
                    None => return err(format!("undefined register: {}", name)),
                }
            }
            Expr::Item => match self.scope.item {
                Some(v) => IV::borrow_ev(v),
                None => return err("item is not available in this context"),
            },
            Expr::ResultField(field) => {
                let res = match self.scope.result {
                    Some(r) => r,
                    None => {
                        return err(format!("result.{} is not available in this context", field))
                    }
                };
                // Enforce output completeness consistently: reading result.stdout or
                // result.stderr when the captured stream is incomplete is an error,
                // never a silently truncated/NULL value. The complete flags remain
                // readable so recipes can test them explicitly.
                let complete_key = match field.as_str() {
                    "stdout" => Some("stdout_complete"),
                    "stderr" => Some("stderr_complete"),
                    _ => None,
                };
                if let Some(k) = complete_key {
                    if let Some(cv) = res.get(k) {
                        if matches!(cv.val, Some(Value::Bool(false))) {
                            return err(format!(
                                "result.{} is incomplete (truncated or non-UTF-8) and cannot be used",
                                field
                            ));
                        }
                    }
                }
                match res.get(field) {
                    Some(v) => IV::borrow_ev(v),
                    None => return err(format!("unknown command result field: result.{}", field)),
                }
            }
            Expr::TemplateVar(name) => {
                let tmpl = match self.scope.template {
                    Some(t) => t,
                    None => {
                        return err(format!(
                            "template.{} is not available in this context",
                            name
                        ))
                    }
                };
                match tmpl.get(name) {
                    Some(v) => IV::borrow_ev(v),
                    None => return err(format!("undefined template variable: template.{}", name)),
                }
            }
            Expr::Str(s) => IV::owned(Value::Str(s.clone()), false),
            Expr::Int(i) => IV::owned(Value::Int(*i), false),
            Expr::Float(f) => IV::owned(Value::Float(*f), false),
            Expr::Bool(b) => IV::owned(Value::Bool(*b), false),
            Expr::Null => IV::owned(Value::Null, false),
        }))
    }

    /// `root.a[0]["b"]`: a missing key or index is Absent (and stays Absent
    /// through the rest of the chain); reading into a value of the wrong
    /// type is a type error; Unknown stays Unknown. A borrowed value is
    /// read in place and an owned one is taken apart, so no step copies.
    fn path(&self, root: &Expr, path: &[Accessor]) -> Result<Out<'a>, ExprError> {
        // An Absent root (an optional variable without a value, or
        // `vars.environment` without `--env`) stays Absent through the rest of
        // the chain (DESIGN §7.9), so `vars.opt.k ?? d` is the default.
        let base = match self.out(root)? {
            Out::V(v) => v,
            absent @ Out::Absent { .. } => return Ok(absent),
        };
        let sensitive = base.sensitive;
        let mut cur = match base.val {
            None => return Ok(Out::V(base)),
            Some(v) => v,
        };
        for acc in path {
            self.step(1)?;
            let absent = |what| Ok(Out::Absent { what, sensitive });
            match (&*cur, acc) {
                (Value::Map(m), Accessor::Key(k)) => {
                    if !m.contains_key(k) {
                        return absent(AbsentWhat::MissingKey(k.clone()));
                    }
                }
                (Value::List(l), Accessor::Index(i)) => {
                    if *i >= l.len() {
                        return absent(AbsentWhat::IndexOutOfRange {
                            index: *i,
                            len: l.len(),
                        });
                    }
                }
                (Value::Map(_), Accessor::Index(_)) => {
                    return err(
                        "type_error: a map is read by key (`.name` or [\"name\"]), not by an \
                         integer index",
                    )
                }
                (Value::List(_), Accessor::Key(_)) => {
                    return err(
                        "type_error: a list is read by an integer index such as [0], not by a key",
                    )
                }
                (other, Accessor::Key(_)) => {
                    return err(format!(
                        "type_error: cannot read a key of {} (only a map has keys)",
                        other.type_name()
                    ))
                }
                (other, Accessor::Index(_)) => {
                    return err(format!(
                        "type_error: cannot index {} (only a list has indexes)",
                        other.type_name()
                    ))
                }
            }
            // The key or index exists (checked above).
            cur = match (cur, acc) {
                (Cow::Borrowed(Value::Map(m)), Accessor::Key(k)) => Cow::Borrowed(&m[k]),
                (Cow::Borrowed(Value::List(l)), Accessor::Index(i)) => Cow::Borrowed(&l[*i]),
                (Cow::Owned(Value::Map(mut m)), Accessor::Key(k)) => {
                    Cow::Owned(m.remove(k).unwrap_or(Value::Null))
                }
                (Cow::Owned(Value::List(mut l)), Accessor::Index(i)) => {
                    Cow::Owned(l.swap_remove(*i))
                }
                _ => unreachable!("checked above"),
            };
        }
        Ok(Out::V(IV {
            val: Some(cur),
            sensitive,
            reason: None,
        }))
    }

    fn coalesce(&self, items: &[Expr]) -> Result<Out<'a>, ExprError> {
        let mut sensitive = false;
        let last = items.len() - 1;
        for (i, item) in items.iter().enumerate() {
            let o = self.out(item)?;
            if i == last {
                return Ok(match o {
                    Out::V(mut v) => {
                        v.sensitive = v.sensitive || sensitive;
                        Out::V(v)
                    }
                    Out::Absent { what, sensitive: s } => Out::Absent {
                        what,
                        sensitive: s || sensitive,
                    },
                });
            }
            match o {
                Out::Absent { sensitive: s, .. } => sensitive = sensitive || s,
                Out::V(v) => match v.val.as_deref() {
                    None => {
                        return Ok(Out::V(IV::unknown_from(v.reason, v.sensitive || sensitive)))
                    }
                    Some(Value::Null) => sensitive = sensitive || v.sensitive,
                    Some(_) => {
                        let s = v.sensitive || sensitive;
                        return Ok(Out::V(IV { sensitive: s, ..v }));
                    }
                },
            }
        }
        unreachable!("a ?? chain has at least two operands")
    }

    fn in_op(&self, x: &Expr, y: &Expr, negated: bool) -> Result<IV<'a>, ExprError> {
        let vx = self.val(x)?;
        let vy = self.val(y)?;
        let sensitive = vx.sensitive || vy.sensitive;
        let (needle, hay) = match (vx.val, vy.val) {
            (None, _) => return Ok(IV::unknown_from(vx.reason, sensitive)),
            (_, None) => return Ok(IV::unknown_from(vy.reason, sensitive)),
            (Some(a), Some(b)) => (a, b),
        };
        let found = match &*hay {
            Value::List(items) => {
                self.step(items.len())?;
                // Each element is compared with the needle: charge the list
                // once and the needle once per element, and at least once
                // (measuring the needle is itself work, also for an empty
                // list; RECHECK R-1). The needle is measured only up to the
                // budget left, so measuring never exceeds what is charged.
                charge_value(&hay)?;
                let needle_work = value_work(&needle, remaining_work());
                charge_total(needle_work.saturating_mul(items.len().max(1)))?;
                // Every element must be comparable with the left side, so the
                // result never depends on where a match is.
                let mut found = false;
                for el in items {
                    match needle.eq_value(el) {
                        Some(eq) => found = found || eq,
                        None => {
                            return err(format!(
                                "type_error: `in` cannot compare {} with a list element of type {}",
                                needle.type_name(),
                                el.type_name()
                            ))
                        }
                    }
                }
                found
            }
            Value::Map(m) => match &*needle {
                Value::Str(k) => {
                    charge_value(&needle)?;
                    m.contains_key(k)
                }
                other => {
                    return err(format!(
                        "type_error: `in` a map tests a string key, got {}",
                        other.type_name()
                    ))
                }
            },
            Value::Str(s) => match &*needle {
                Value::Str(sub) => {
                    charge_value(&hay)?;
                    charge_value(&needle)?;
                    s.contains(sub.as_str())
                }
                other => {
                    return err(format!(
                        "type_error: `in` a string tests a substring, got {}",
                        other.type_name()
                    ))
                }
            },
            other => {
                return err(format!(
                    "type_error: the right side of `in` must be a list, map or string, got {}",
                    other.type_name()
                ))
            }
        };
        Ok(IV::owned(Value::Bool(found != negated), sensitive))
    }

    fn call(&self, f: Func, args: &[Expr]) -> Result<Out<'a>, ExprError> {
        if f == Func::Defined {
            return Ok(Out::V(match self.out(&args[0])? {
                Out::Absent { sensitive, .. } => IV::owned(Value::Bool(false), sensitive),
                Out::V(v) if v.val.is_none() => v,
                Out::V(v) => IV::owned(Value::Bool(true), v.sensitive),
            }));
        }
        let mut vals: Vec<Cow<'a, Value>> = Vec::with_capacity(args.len());
        let mut sensitive = false;
        for a in args {
            let v = self.val(a)?;
            sensitive = sensitive || v.sensitive;
            match v.val {
                None => return Ok(Out::V(IV::unknown_from(v.reason, sensitive))),
                Some(x) => vals.push(x),
            }
        }
        let type_err = |want: &str, got: &Value| func_type_error(f, want, got);
        // A string argument is scanned or copied: charge it.
        fn string(f: Func, v: &Value) -> Result<&str, ExprError> {
            match v {
                Value::Str(s) => {
                    charge_value(v)?;
                    Ok(s.as_str())
                }
                other => Err(func_type_error(f, "string", other)),
            }
        }
        // `keys`/`values`/`items` build a new value from the whole map.
        let map = |v: &Value| -> Result<(), ExprError> {
            match v {
                Value::Map(m) => {
                    self.step(m.len())?;
                    charge_value(v)
                }
                other => Err(type_err("map", other)),
            }
        };
        let result = match f {
            Func::Defined => unreachable!(),
            Func::Length => Value::Int(match &*vals[0] {
                Value::List(l) => l.len() as i64,
                Value::Map(m) => m.len() as i64,
                Value::Str(s) => {
                    charge_value(&vals[0])?;
                    s.chars().count() as i64
                }
                other => return Err(type_err("list, map or string", other)),
            }),
            Func::Lower => Value::Str(string(f, &vals[0])?.to_lowercase()),
            Func::Upper => Value::Str(string(f, &vals[0])?.to_uppercase()),
            Func::Trim => Value::Str(string(f, &vals[0])?.trim().to_string()),
            Func::StartsWith => Value::Bool(string(f, &vals[0])?.starts_with(string(f, &vals[1])?)),
            Func::EndsWith => Value::Bool(string(f, &vals[0])?.ends_with(string(f, &vals[1])?)),
            Func::VersionCompare => {
                let a = string(f, &vals[0])?;
                let op = string(f, &vals[1])?;
                let b = string(f, &vals[2])?;
                let op = version_op(op).ok_or_else(|| {
                    ExprError("type_error: invalid version_compare() operator".into())
                })?;
                let (pa, pb) = match (parse_version(a), parse_version(b)) {
                    (Some(pa), Some(pb)) => (pa, pb),
                    _ => {
                        return err(
                            "invalid_version: version_compare() takes versions made of digits \
                             separated by dots (such as 1.24.0)",
                        )
                    }
                };
                let ord = cmp_versions(&pa, &pb);
                Value::Bool(match op {
                    CmpOp::Eq => ord.is_eq(),
                    CmpOp::Ne => ord.is_ne(),
                    CmpOp::Lt => ord.is_lt(),
                    CmpOp::Le => ord.is_le(),
                    CmpOp::Gt => ord.is_gt(),
                    CmpOp::Ge => ord.is_ge(),
                })
            }
            Func::Keys | Func::Values | Func::Items => {
                map(&vals[0])?;
                let m = match vals.pop() {
                    Some(Cow::Owned(Value::Map(m))) => m,
                    Some(Cow::Borrowed(Value::Map(m))) => m.clone(),
                    _ => unreachable!("checked by map()"),
                };
                match f {
                    Func::Keys => Value::List(m.into_keys().map(Value::Str).collect()),
                    Func::Values => Value::List(m.into_values().collect()),
                    _ => Value::List(
                        m.into_iter()
                            .map(|(k, v)| {
                                let mut item = BTreeMap::new();
                                item.insert("key".to_string(), Value::Str(k));
                                item.insert("value".to_string(), v);
                                Value::Map(item)
                            })
                            .collect(),
                    ),
                }
            }
        };
        Ok(Out::V(IV::owned(result, sensitive)))
    }

    /// `&&` / `||` over one or more operands, left to right, with the
    /// three-valued table of DESIGN §7.7: the dominant value (`false` for
    /// `&&`, `true` for `||`) short-circuits, even after an Unknown;
    /// otherwise any Unknown makes the result Unknown. Every operand must be
    /// boolean or Unknown. Equivalent to the earlier left-nested binary
    /// evaluation.
    fn logic(&self, items: &[Expr], op: LogicOp) -> Result<IV<'a>, ExprError> {
        let (dominant, name) = match op {
            LogicOp::And => (false, "&&"),
            LogicOp::Or => (true, "||"),
        };
        let mut sensitive = false;
        let mut unknown: Option<Option<UnknownInfo>> = None;
        for item in items {
            let v = self.val(item)?;
            sensitive = sensitive || v.sensitive;
            match v.val.as_deref() {
                Some(Value::Bool(b)) if *b == dominant => {
                    return Ok(IV::owned(Value::Bool(dominant), sensitive))
                }
                Some(Value::Bool(_)) => {}
                None => {
                    if unknown.is_none() {
                        unknown = Some(v.reason);
                    }
                }
                Some(other) => {
                    return err(format!(
                        "operator {} requires boolean, got {}",
                        name,
                        other.type_name()
                    ))
                }
            }
        }
        Ok(match unknown {
            Some(reason) => IV::unknown_from(reason, sensitive),
            None => IV::owned(Value::Bool(!dominant), sensitive),
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LogicOp {
    And,
    Or,
}

/// Digits separated by dots: `1`, `1.24`, `2.0.10`. Each part at most 18
/// digits so it fits a `u64`.
fn parse_version(s: &str) -> Option<Vec<u64>> {
    s.split('.')
        .map(|p| {
            if p.is_empty() || p.len() > 18 || !p.bytes().all(|b| b.is_ascii_digit()) {
                None
            } else {
                p.parse().ok()
            }
        })
        .collect()
}

/// Numeric, part by part; a missing part counts as 0 (`1.0` == `1`).
fn cmp_versions(a: &[u64], b: &[u64]) -> std::cmp::Ordering {
    let n = a.len().max(b.len());
    for i in 0..n {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        match x.cmp(&y) {
            std::cmp::Ordering::Equal => continue,
            other => return other,
        }
    }
    std::cmp::Ordering::Equal
}

pub fn eval_expr(e: &Expr, scope: &Scope) -> Result<EvalVal, ExprError> {
    eval_expr_with_limit(e, scope, MAX_EVAL_STEPS)
}

fn eval_expr_with_limit(e: &Expr, scope: &Scope, max_steps: usize) -> Result<EvalVal, ExprError> {
    with_eval_budget(|| {
        let v = Ctx {
            scope,
            steps: Cell::new(0),
            max_steps,
        }
        .val(e)?;
        into_eval_val(v)
    })
}

fn func_type_error(f: Func, want: &str, got: &Value) -> ExprError {
    ExprError(format!(
        "type_error: {}() requires {}, got {}",
        f.name(),
        want,
        got.type_name()
    ))
}

fn register_field<'a>(
    view: &'a BTreeMap<String, EvalVal>,
    name: &str,
    field: &str,
) -> Result<IV<'a>, ExprError> {
    // Command output that is incomplete (truncated, over the register
    // limit or non-UTF-8) must not be silently used as an empty/truncated
    // value (DESIGN §10.5).
    let complete_key = match field {
        "stdout" => Some("stdout_complete"),
        "stderr" => Some("stderr_complete"),
        _ => None,
    };
    if let Some(k) = complete_key {
        if view
            .get(k)
            .is_some_and(|c| matches!(c.val, Some(Value::Bool(false))))
        {
            return err(format!(
                "register output field {} is incomplete (truncated, over register_limit_bytes or non-UTF-8) and cannot be used",
                field
            ));
        }
    }
    match view.get(field) {
        Some(v) => Ok(IV::borrow_ev(v)),
        None => err(format!(
            "unknown_field: registers.{}.{} is not a field of this register",
            name, field
        )),
    }
}

fn compare(x: &Value, op: CmpOp, y: &Value) -> Result<bool, ExprError> {
    match op {
        CmpOp::Eq => x.eq_value(y).ok_or_else(|| {
            ExprError(format!(
                "cannot compare {} and {}",
                x.type_name(),
                y.type_name()
            ))
        }),
        CmpOp::Ne => x.eq_value(y).map(|b| !b).ok_or_else(|| {
            ExprError(format!(
                "cannot compare {} and {}",
                x.type_name(),
                y.type_name()
            ))
        }),
        CmpOp::Lt | CmpOp::Le | CmpOp::Gt | CmpOp::Ge => match (x, y) {
            (Value::Int(a), Value::Int(b)) => Ok(ord_cmp(*a, *b, op)),
            (Value::Float(a), Value::Float(b)) => Ok(ord_cmp(*a, *b, op)),
            (Value::Int(a), Value::Float(b)) => Ok(ord_cmp(*a as f64, *b, op)),
            (Value::Float(a), Value::Int(b)) => Ok(ord_cmp(*a, *b as f64, op)),
            (Value::Str(a), Value::Str(b)) => {
                let ord = a.cmp(b);
                Ok(match op {
                    CmpOp::Lt => ord.is_lt(),
                    CmpOp::Le => ord.is_le(),
                    CmpOp::Gt => ord.is_gt(),
                    CmpOp::Ge => ord.is_ge(),
                    _ => unreachable!(),
                })
            }
            _ => Err(ExprError(format!(
                "ordering is not defined for {} and {}",
                x.type_name(),
                y.type_name()
            ))),
        },
    }
}

fn ord_cmp<T: PartialOrd>(a: T, b: T, op: CmpOp) -> bool {
    match op {
        CmpOp::Lt => a < b,
        CmpOp::Le => a <= b,
        CmpOp::Gt => a > b,
        CmpOp::Ge => a >= b,
        _ => unreachable!(),
    }
}

// ---------------------------------------------------------------------------
// Interpolation
// ---------------------------------------------------------------------------

enum Segment {
    Literal(String),
    Expr(Expr),
}

/// Evaluate a string that may contain `{{ ... }}` interpolation tokens.
/// A string consisting solely of one interpolation retains the expression type.
pub fn eval_interpolated(s: &str, scope: &Scope) -> Result<EvalVal, ExprError> {
    with_eval_budget(|| eval_interpolated_in_budget(s, scope))
}

fn eval_interpolated_in_budget(s: &str, scope: &Scope) -> Result<EvalVal, ExprError> {
    let segments = split_interpolation(s)?;
    if segments.len() == 1 {
        if let Segment::Expr(e) = &segments[0] {
            return eval_expr(e, scope);
        }
    }
    let mut out = String::new();
    let mut sensitive = false;
    for seg in &segments {
        match seg {
            Segment::Literal(l) => out.push_str(l),
            Segment::Expr(e) => {
                let v = eval_expr(e, scope)?;
                sensitive = sensitive || v.sensitive;
                match v.val {
                    None => return Ok(EvalVal::unknown_from(v.reason, sensitive)),
                    Some(val) => match val.canonical_scalar_string() {
                        Some(sv) => {
                            // The text is copied into the result once more.
                            charge_value(&val)?;
                            out.push_str(&sv)
                        }
                        None => {
                            return err(format!(
                                "interpolated value must be a scalar, got {}",
                                val.type_name()
                            ))
                        }
                    },
                }
            }
        }
    }
    Ok(EvalVal::with(Value::Str(out), sensitive))
}

fn split_interpolation(s: &str) -> Result<Vec<Segment>, ExprError> {
    let chars: Vec<char> = s.chars().collect();
    let mut segments = Vec::new();
    let mut lit = String::new();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '\\' && i + 2 < chars.len() && chars[i + 1] == '{' && chars[i + 2] == '{' {
            lit.push('{');
            lit.push('{');
            i += 3;
            continue;
        }
        if chars[i] == '{' && i + 1 < chars.len() && chars[i + 1] == '{' {
            if !lit.is_empty() {
                segments.push(Segment::Literal(std::mem::take(&mut lit)));
            }
            let start = i + 2;
            let end = find_close(&chars, start)
                .ok_or_else(|| ExprError("unterminated interpolation {{ ... }}".into()))?;
            let inner: String = chars[start..end].iter().collect();
            let expr = parse_expr(&inner)?;
            segments.push(Segment::Expr(expr));
            i = end + 2;
            continue;
        }
        lit.push(chars[i]);
        i += 1;
    }
    if !lit.is_empty() {
        segments.push(Segment::Literal(lit));
    }
    if segments.is_empty() {
        segments.push(Segment::Literal(String::new()));
    }
    Ok(segments)
}

fn find_close(chars: &[char], start: usize) -> Option<usize> {
    let mut i = start;
    let mut quote: Option<char> = None;
    while i < chars.len() {
        let c = chars[i];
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
                } else if c == '}' && i + 1 < chars.len() && chars[i + 1] == '}' {
                    return Some(i);
                }
            }
        }
        i += 1;
    }
    None
}

/// For every start position, what [`find_close`] would return from there:
/// the index of the closing `}}`, or `None`. Built right to left in one
/// pass, so looking up every `{{` of a string costs linear time, also when
/// many of them are never closed (M-2).
pub(crate) fn close_table(chars: &[char]) -> Vec<Option<usize>> {
    let n = chars.len();
    // Inside a quote of `q` from position j: where the closing `q` is.
    let quote_end = |q: char| {
        let mut t: Vec<Option<usize>> = vec![None; n + 2];
        for j in (0..n).rev() {
            t[j] = if chars[j] == '\\' {
                t[j + 2]
            } else if chars[j] == q {
                Some(j)
            } else {
                t[j + 1]
            };
        }
        t
    };
    let dq = quote_end('"');
    let sq = quote_end('\'');
    let mut t: Vec<Option<usize>> = vec![None; n + 2];
    for i in (0..n).rev() {
        let c = chars[i];
        t[i] = if c == '"' || c == '\'' {
            let ends = if c == '"' { &dq } else { &sq };
            ends[i + 1].and_then(|e| t[e + 1])
        } else if c == '}' && i + 1 < n && chars[i + 1] == '}' {
            Some(i)
        } else {
            t[i + 1]
        };
    }
    t
}

/// Recursively evaluate interpolation over a nested value.
pub fn eval_value_interpolated(v: &Value, scope: &Scope) -> Result<EvalVal, ExprError> {
    with_eval_budget(|| eval_value_interpolated_in_budget(v, scope))
}

fn eval_value_interpolated_in_budget(v: &Value, scope: &Scope) -> Result<EvalVal, ExprError> {
    match v {
        Value::Str(s) => eval_interpolated(s, scope),
        Value::Null => Ok(EvalVal::known(Value::Null)),
        Value::Bool(_) | Value::Int(_) | Value::Float(_) => Ok(EvalVal::known(v.clone())),
        Value::List(items) => {
            let mut out = Vec::with_capacity(items.len());
            let mut sensitive = false;
            for item in items {
                let ev = eval_value_interpolated_in_budget(item, scope)?;
                sensitive = sensitive || ev.sensitive;
                match ev.val {
                    Some(val) => out.push(val),
                    None => return Ok(EvalVal::unknown_from(ev.reason, sensitive)),
                }
            }
            Ok(EvalVal::with(Value::List(out), sensitive))
        }
        Value::Map(m) => {
            let mut out = BTreeMap::new();
            let mut sensitive = false;
            for (k, item) in m {
                let ev = eval_value_interpolated_in_budget(item, scope)?;
                sensitive = sensitive || ev.sensitive;
                match ev.val {
                    Some(val) => {
                        out.insert(k.clone(), val);
                    }
                    None => return Ok(EvalVal::unknown_from(ev.reason, sensitive)),
                }
            }
            Ok(EvalVal::with(Value::Map(out), sensitive))
        }
    }
}

/// Evaluate a `when`/`changed_when` expression that must produce a boolean or Unknown.
pub fn eval_boolean(e: &Expr, scope: &Scope) -> Result<EvalVal, ExprError> {
    let v = eval_expr(e, scope)?;
    match &v.val {
        None => Ok(v),
        Some(Value::Bool(_)) => Ok(v),
        Some(other) => err(format!(
            "boolean expression required, got {}",
            other.type_name()
        )),
    }
}

/// Collect the register names referenced by an expression. Used to validate the
/// direct dependency requirement (DESIGN §10.5).
pub fn collect_register_refs(
    e: &Expr,
    out: &mut std::collections::BTreeSet<String>,
    names: &mut std::collections::BTreeSet<String>,
) {
    match e {
        Expr::Or(items) | Expr::And(items) => {
            for i in items {
                collect_register_refs(i, out, names);
            }
        }
        Expr::Cmp(a, _, b) | Expr::In(a, b, _) => {
            collect_register_refs(a, out, names);
            collect_register_refs(b, out, names);
        }
        Expr::Coalesce(items) | Expr::Call(_, items) => {
            for i in items {
                collect_register_refs(i, out, names);
            }
        }
        Expr::Not(a) | Expr::IsNull(a, _) | Expr::Path(a, _) => {
            collect_register_refs(a, out, names)
        }
        Expr::Register(name, _) => {
            out.insert(name.clone());
        }
        Expr::Var(name) => {
            names.insert(name.clone());
        }
        Expr::ResultField(name) => {
            names.insert(name.clone());
        }
        Expr::Item => {}
        Expr::Fact(_)
        | Expr::Probe(..)
        | Expr::Resource(..)
        | Expr::Str(_)
        | Expr::Int(_)
        | Expr::Float(_)
        | Expr::Bool(_)
        | Expr::Null
        | Expr::TemplateVar(_) => {}
    }
}

/// A Jinja-style tag in a template body (see [`unsupported_template_tag`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TemplateTag {
    /// `{%` (a statement such as `if`, `for` or `set`) or `{#` (a comment).
    pub opener: &'static str,
    /// 1-based line, and 1-based column in characters, of the opener.
    pub line: usize,
    pub column: usize,
}

impl TemplateTag {
    /// What is wrong and what to write instead. Carries no template text, so
    /// it is safe for a sensitive template too.
    pub fn describe(&self) -> String {
        let (kind, closer) = if self.opener == "{%" {
            ("statement", "%}")
        } else {
            ("comment", "#}")
        };
        format!(
            "line {}, column {}: `{} ... {}` is a Jinja {} tag, which Sinter templates do not support \
             (only `{{{{ expression }}}}` interpolation is rendered; write {{{{ \"{}\" }}}} for a literal `{}`)",
            self.line, self.column, self.opener, closer, kind, self.opener, self.opener
        )
    }
}

/// The first Jinja statement (`{% ... %}`) or comment (`{# ... #}`) tag in a
/// template body, outside `{{ ... }}` interpolations.
///
/// Sinter templates render only `{{ expression }}` (DESIGN §26.4). Such a tag
/// used to be published verbatim, so a template ported from Jinja/Ansible
/// produced a broken file without any error; the caller now refuses it. This
/// is detection, not parsing; nothing is interpreted. An opener is a tag when
/// the nearest closer of its own kind (`%}` for `{%`, `#}` for `{#`) that
/// starts after the opener comes before any further opener of that kind.
/// Text that merely contains an opener stays plain text: an opener with no
/// such closer (an Elixir map in a tuple, a Perl `{%h}`), a closer of the
/// other kind, and a `{#` directly after `$` (shell `${#var}`). Interpolations
/// and `\{{` are skipped, so a closer written inside `{{ "%}" }}` closes
/// nothing.
pub fn unsupported_template_tag(s: &str) -> Option<TemplateTag> {
    let chars: Vec<char> = s.chars().collect();
    let close = close_table(&chars);
    // Positions of openers and closers outside interpolations, per kind:
    // index 0 is the statement kind (`%`), index 1 the comment kind (`#`).
    let mut openers: [Vec<usize>; 2] = Default::default();
    let mut closers: [Vec<usize>; 2] = Default::default();
    let mut i = 0;
    while i < chars.len() {
        let next = chars.get(i + 1).copied();
        if chars[i] == '\\' && next == Some('{') && chars.get(i + 2) == Some(&'{') {
            i += 3;
            continue;
        }
        if chars[i] == '{' && next == Some('{') {
            // An unterminated interpolation is the expression parser's error;
            // here it is ordinary text.
            if let Some(end) = close[i + 2] {
                i = end + 2;
                continue;
            }
        }
        for (kind, c) in [(0, '%'), (1, '#')] {
            if chars[i] == '{' && next == Some(c) && (kind == 0 || i == 0 || chars[i - 1] != '$') {
                openers[kind].push(i);
            }
            if chars[i] == c && next == Some('}') {
                closers[kind].push(i);
            }
        }
        i += 1;
    }
    let found = (0..2)
        .filter_map(|kind| {
            openers[kind].iter().enumerate().find_map(|(n, &open)| {
                let at = closers[kind].partition_point(|&c| c < open + 2);
                let close = *closers[kind].get(at)?;
                let before_next_opener = openers[kind].get(n + 1).is_none_or(|&o| close < o);
                before_next_opener.then_some((open, kind))
            })
        })
        .min()?;
    let (at, kind) = found;
    let before = &chars[..at];
    let line_start = before.iter().rposition(|&c| c == '\n').map_or(0, |n| n + 1);
    Some(TemplateTag {
        opener: if kind == 0 { "{%" } else { "{#" },
        line: 1 + before.iter().filter(|&&c| c == '\n').count(),
        column: 1 + at - line_start,
    })
}

/// Whether an expression text contains any interpolation token.
pub fn has_interpolation(s: &str) -> bool {
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '\\' && i + 2 < chars.len() && chars[i + 1] == '{' && chars[i + 2] == '{' {
            i += 3;
            continue;
        }
        if chars[i] == '{' && i + 1 < chars.len() && chars[i + 1] == '{' {
            return true;
        }
        i += 1;
    }
    false
}

pub fn format_value_plain(v: &Value) -> String {
    match v {
        Value::Str(s) => s.clone(),
        Value::Int(i) => i.to_string(),
        Value::Float(f) => format_float(*f),
        Value::Bool(b) => b.to_string(),
        Value::Null => "null".to_string(),
        _ => format!("{}", v),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scope_with(vars: &BTreeMap<String, EvalVal>) -> Scope<'_> {
        Scope {
            vars: Some(vars),
            absent_vars: None,
            facts: None,
            registers: None,
            resources: None,
            item: None,
            result: None,
            template: None,
            unresolved: None,
        }
    }

    fn ev(src: &str) -> EvalVal {
        let vars = BTreeMap::new();
        let s = scope_with(&vars);
        eval_expr(&parse_expr(src).unwrap(), &s).unwrap()
    }

    fn evb(src: &str) -> Option<bool> {
        ev(src).val.and_then(|v| v.as_bool())
    }

    #[test]
    fn numeric_comparison() {
        assert_eq!(evb("1 < 2"), Some(true));
        assert_eq!(evb("2 <= 2"), Some(true));
        assert_eq!(evb("1 == 1.0"), Some(true));
        assert_eq!(evb("1 != 2"), Some(true));
    }

    #[test]
    fn string_comparison() {
        assert_eq!(evb("\"a\" < \"b\""), Some(true));
        assert_eq!(evb("\"a\" == \"a\""), Some(true));
    }

    #[test]
    fn boolean_ops() {
        assert_eq!(evb("true && false"), Some(false));
        assert_eq!(evb("true || false"), Some(true));
        assert_eq!(evb("!false"), Some(true));
    }

    #[test]
    fn ordering_boolean_errors() {
        assert!(eval_expr(
            &parse_expr("true < false").unwrap(),
            &scope_with(&BTreeMap::new())
        )
        .is_err());
    }

    #[test]
    fn short_circuit_avoids_undefined() {
        // false && undefined => false, no error
        assert_eq!(evb("false && vars.nope"), Some(false));
        assert_eq!(evb("true || vars.nope"), Some(true));
    }

    #[test]
    fn undefined_is_error_when_evaluated() {
        assert!(eval_expr(
            &parse_expr("vars.nope").unwrap(),
            &scope_with(&BTreeMap::new())
        )
        .is_err());
    }

    #[test]
    fn unknown_table() {
        let mut vars = BTreeMap::new();
        vars.insert("u".to_string(), EvalVal::unknown());
        let s = Scope {
            vars: Some(&vars),
            absent_vars: None,
            facts: None,
            registers: None,
            resources: None,
            item: None,
            result: None,
            template: None,
            unresolved: None,
        };

        fn run(src: &str, s: &Scope) -> Option<bool> {
            let e = parse_expr(src).unwrap();
            eval_boolean(&e, s).unwrap().val.and_then(|v| v.as_bool())
        }

        // false && Unknown => false
        assert_eq!(run("false && vars.u", &s), Some(false));
        // Unknown && false => false
        assert_eq!(run("vars.u && false", &s), Some(false));
        // true && Unknown => Unknown
        assert_eq!(run("true && vars.u", &s), None);
        // Unknown && true => Unknown
        assert_eq!(run("vars.u && true", &s), None);
        // true || Unknown => true
        assert_eq!(run("true || vars.u", &s), Some(true));
        // Unknown || true => true
        assert_eq!(run("vars.u || true", &s), Some(true));
        // false || Unknown => Unknown
        assert_eq!(run("false || vars.u", &s), None);
        // Unknown || false => Unknown
        assert_eq!(run("vars.u || false", &s), None);
        // !Unknown => Unknown
        assert_eq!(run("!vars.u", &s), None);
        // comparison with Unknown => Unknown
        assert_eq!(run("vars.u == 1", &s), None);
    }

    #[test]
    fn interpolation_type_retention() {
        let mut vars = BTreeMap::new();
        vars.insert("n".to_string(), EvalVal::known(Value::Int(5)));
        let s = Scope {
            vars: Some(&vars),
            absent_vars: None,
            facts: None,
            registers: None,
            resources: None,
            item: None,
            result: None,
            template: None,
            unresolved: None,
        };
        let v = eval_interpolated("{{ vars.n }}", &s).unwrap();
        assert_eq!(v.val, Some(Value::Int(5)));
        let v = eval_interpolated("x={{ vars.n }}", &s).unwrap();
        assert_eq!(v.val, Some(Value::Str("x=5".into())));
    }

    #[test]
    fn escaped_interpolation() {
        let vars = BTreeMap::new();
        let s = scope_with(&vars);
        let v = eval_interpolated("\\{{not an expr}}", &s).unwrap();
        assert_eq!(v.val, Some(Value::Str("{{not an expr}}".into())));
    }

    #[test]
    fn sensitive_propagation() {
        let mut vars = BTreeMap::new();
        vars.insert(
            "secret".to_string(),
            EvalVal::known_sensitive(Value::Str("hunter2".into())),
        );
        let s = Scope {
            vars: Some(&vars),
            absent_vars: None,
            facts: None,
            registers: None,
            resources: None,
            item: None,
            result: None,
            template: None,
            unresolved: None,
        };
        let v = eval_interpolated("pw={{ vars.secret }}", &s).unwrap();
        assert!(v.sensitive);
    }

    #[test]
    fn error_category_redacts_raw_values() {
        let e = parse_expr("987654321098765.43.21").unwrap_err();
        assert_eq!(e.category(), "invalid numeric literal");
        assert!(!e.category().contains("987654"));
        let e = parse_expr("R8_TEXT_SENTINEL_m4n5").unwrap_err();
        assert_eq!(e.category(), "unqualified reference");
        assert!(!e.category().contains("R8_TEXT"));
    }

    /// Run `f` on a thread with a deliberately small stack, so unbounded
    /// recursion in parsing, evaluation or drop would abort the test (Z-2).
    fn on_small_stack<F: FnOnce() + Send + 'static>(f: F) {
        std::thread::Builder::new()
            .stack_size(128 * 1024)
            .spawn(f)
            .unwrap()
            .join()
            .expect("small-stack thread panicked");
    }

    fn is_too_deep(r: Result<Expr, ExprError>) -> bool {
        matches!(r, Err(e) if e.0.starts_with("expression_too_deep")
            && e.category() == "expression too deep")
    }

    #[test]
    fn nesting_depth_32_is_accepted_and_33_is_refused() {
        let nots = |n: usize| format!("{}true", "!".repeat(n));
        let parens = |n: usize| format!("{}true{}", "(".repeat(n), ")".repeat(n));
        assert_eq!(evb(&nots(32)), Some(true));
        assert!(is_too_deep(parse_expr(&nots(33))));
        assert_eq!(evb(&parens(32)), Some(true));
        assert!(is_too_deep(parse_expr(&parens(33))));
        // Parentheses and `!` count together.
        let mixed = |n: usize| format!("{}true{}", "!(".repeat(n), ")".repeat(n));
        assert_eq!(evb(&mixed(16)), Some(true));
        assert!(is_too_deep(parse_expr(&mixed(17))));
        // Spaced-out `!` (not one lexical run) is caught by the parser count.
        let spaced = format!("{}true", "! ( ".repeat(16) + "!");
        assert!(parse_expr(&(spaced.clone() + &")".repeat(16))).is_err());
        // Depth is nesting, not count: many siblings at depth 1 are fine.
        let siblings = vec!["(true)"; 200].join(" && ");
        assert_eq!(evb(&siblings), Some(true));
    }

    #[test]
    fn deep_inputs_below_the_length_limit_are_refused_without_recursing() {
        on_small_stack(|| {
            assert!(is_too_deep(parse_expr(&"!".repeat(4000))));
            assert!(is_too_deep(parse_expr(&"(".repeat(4000))));
            let p = format!("{}true{}", "(".repeat(2000), ")".repeat(2000));
            assert!(is_too_deep(parse_expr(&p)));
            assert!(is_too_deep(parse_expr(&"!(".repeat(2000))));
        });
    }

    #[test]
    fn a_million_nots_or_parentheses_are_refused() {
        on_small_stack(|| {
            for src in [
                "!".repeat(1_000_000),
                format!("{}true{}", "(".repeat(1_000_000), ")".repeat(1_000_000)),
            ] {
                let e = parse_expr(&src).unwrap_err();
                assert!(e.0.starts_with("expression_too_long"), "{}", e.category());
                assert_eq!(e.category(), "expression too long");
            }
        });
    }

    #[test]
    fn expression_length_limit_boundary() {
        let at = |n: usize| format!("\"{}\" == \"x\"", "a".repeat(n - 9));
        assert_eq!(at(MAX_EXPR_LEN).len(), MAX_EXPR_LEN);
        assert_eq!(evb(&at(MAX_EXPR_LEN)), Some(false));
        let e = parse_expr(&at(MAX_EXPR_LEN + 1)).unwrap_err();
        assert_eq!(e.category(), "expression too long");
        // The message names sizes only, never the expression text.
        assert!(!e.0.contains("aaaa"), "{}", e.0);
    }

    #[test]
    fn a_long_logical_chain_builds_a_flat_tree() {
        // The longest `&&` / `||` chains that fit the length limit parse,
        // evaluate and drop on a small stack: the chain is one n-ary node.
        on_small_stack(|| {
            let n = MAX_EXPR_LEN / 6;
            let and = vec!["true"; n].join("&&");
            assert!(and.len() <= MAX_EXPR_LEN);
            let e = parse_expr(&and).unwrap();
            assert!(matches!(&e, Expr::And(items) if items.len() == n));
            let vars = BTreeMap::new();
            let v = eval_expr(&e, &scope_with(&vars)).unwrap();
            assert_eq!(v.val, Some(Value::Bool(true)));
            let or = vec!["false"; MAX_EXPR_LEN / 7].join("||");
            let v = eval_expr(&parse_expr(&or).unwrap(), &scope_with(&vars)).unwrap();
            assert_eq!(v.val, Some(Value::Bool(false)));
            drop(e);
        });
    }

    #[test]
    fn n_ary_logic_matches_the_three_valued_table() {
        let mut vars = BTreeMap::new();
        vars.insert("u".to_string(), EvalVal::unknown());
        vars.insert("s".to_string(), EvalVal::known_sensitive(Value::Bool(true)));
        vars.insert("n".to_string(), EvalVal::known(Value::Int(1)));
        let s = scope_with(&vars);
        let run = |src: &str| eval_boolean(&parse_expr(src).unwrap(), &s);
        let b = |src: &str| run(src).unwrap().val.and_then(|v| v.as_bool());
        assert_eq!(b("vars.u && true && false"), Some(false));
        assert_eq!(b("vars.u && true && true"), None);
        assert_eq!(b("vars.u || false || true"), Some(true));
        assert_eq!(b("vars.u || false || false"), None);
        assert_eq!(b("true && true && true"), Some(true));
        assert_eq!(b("false || false || false"), Some(false));
        // Short-circuit stops before a later error.
        assert_eq!(b("vars.u && false && vars.missing"), Some(false));
        assert_eq!(b("true || vars.missing || vars.n"), Some(true));
        // A non-boolean operand is an error, not false.
        assert!(run("true && vars.n").is_err());
        assert!(run("vars.u || vars.n").is_err());
        // Sensitivity accumulates over evaluated operands only.
        assert!(run("true && vars.s").unwrap().sensitive);
        assert!(!run("false && vars.s").unwrap().sensitive);
        assert!(run("vars.s && false").unwrap().sensitive);
    }

    // -----------------------------------------------------------------------
    // E0: structured references, `in`, `??`, `is null`, functions, limits
    // -----------------------------------------------------------------------

    fn e0_vars() -> BTreeMap<String, EvalVal> {
        let y = |s: &str| crate::yaml::parse_yaml(s).unwrap();
        let mut vars = BTreeMap::new();
        vars.insert(
            "vhosts".to_string(),
            EvalVal::known(y(
                "- server_name: a.example\n  port: 80\n- server_name: b.example\n  port: 8080\n",
            )),
        );
        vars.insert(
            "limits".to_string(),
            EvalVal::known(y("nofile: 1024\n\"with space\": 1\nnull_v: null\n")),
        );
        vars.insert("list".to_string(), EvalVal::known(y("[a, b, c]")));
        vars.insert(
            "empty_list".to_string(),
            EvalVal::known(Value::List(vec![])),
        );
        vars.insert(
            "empty_map".to_string(),
            EvalVal::known(Value::Map(BTreeMap::new())),
        );
        vars.insert("ints".to_string(), EvalVal::known(y("[1, 2, 3]")));
        vars.insert("mixed".to_string(), EvalVal::known(y("[1, \"1\"]")));
        vars.insert(
            "s".to_string(),
            EvalVal::known(Value::Str("  Hello World  ".into())),
        );
        vars.insert("n".to_string(), EvalVal::known(Value::Int(5)));
        vars.insert("f".to_string(), EvalVal::known(Value::Float(-0.0)));
        vars.insert("nul".to_string(), EvalVal::known(Value::Null));
        vars.insert("t".to_string(), EvalVal::known(Value::Bool(true)));
        vars.insert(
            "u".to_string(),
            EvalVal::unknown_because(UnknownReason::RegisterNotRun, Some("producer".into())),
        );
        vars.insert(
            "secret".to_string(),
            EvalVal::known_sensitive(y(
                "db_password: SENTINEL_PW_e0x9\nlist: [SENTINEL_ITEM_e0x9]\n",
            )),
        );
        vars.insert(
            "secret_s".to_string(),
            EvalVal::known_sensitive(Value::Str("SENTINEL_STR_e0x9".into())),
        );
        vars.insert(
            "uni".to_string(),
            EvalVal::known(y("\"キー\": 値\n\"é\": 1\n")),
        );
        vars
    }

    fn e0(src: &str) -> Result<EvalVal, ExprError> {
        let vars = e0_vars();
        let item =
            EvalVal::known(crate::yaml::parse_yaml("name: web\nports: [80, 443]\n").unwrap());
        let mut template = BTreeMap::new();
        template.insert(
            "backends".to_string(),
            EvalVal::known(
                crate::yaml::parse_yaml("- addr: 192.0.2.1\n- addr: 192.0.2.2\n").unwrap(),
            ),
        );
        let s = Scope {
            vars: Some(&vars),
            absent_vars: None,
            facts: None,
            registers: None,
            resources: None,
            item: Some(&item),
            result: None,
            template: Some(&template),
            unresolved: None,
        };
        eval_expr(&parse_expr(src)?, &s)
    }

    fn e0v(src: &str) -> Value {
        e0(src)
            .unwrap_or_else(|e| panic!("{src}: {e}"))
            .val
            .unwrap_or_else(|| panic!("{src}: unknown"))
    }

    fn e0err(src: &str) -> String {
        match e0(src) {
            Ok(v) => panic!("{src}: expected an error, got {:?}", v.val),
            Err(e) => e.0,
        }
    }

    fn s(v: &str) -> Value {
        Value::Str(v.into())
    }

    /// v1.18.0 V2: a declared optional variable without a value is Absent.
    fn with_absent(src: &str) -> Result<EvalVal, ExprError> {
        let vars = BTreeMap::from([("x".to_string(), EvalVal::known(Value::Int(1)))]);
        let absent = BTreeSet::from(["opt".to_string()]);
        let scope = Scope::static_scope(&vars, None).with_absent(&absent);
        eval_expr(&parse_expr(src)?, &scope)
    }

    #[test]
    fn an_absent_optional_variable_reads_only_through_defined_and_coalesce() {
        let v = |src: &str| with_absent(src).unwrap().val.unwrap();
        assert_eq!(v("vars.opt ?? 7"), Value::Int(7));
        assert_eq!(v("vars.opt.k ?? 8"), Value::Int(8));
        assert_eq!(v("vars.opt[0] ?? 9"), Value::Int(9));
        assert_eq!(v("defined(vars.opt)"), Value::Bool(false));
        assert_eq!(v("defined(vars.opt.k)"), Value::Bool(false));
        assert_eq!(v("defined(vars.opt) && vars.opt == 1"), Value::Bool(false));
        assert_eq!(v("!defined(vars.opt) || vars.opt == 1"), Value::Bool(true));
        for bad in [
            "vars.opt",
            "vars.opt == 1",
            "vars.opt.k",
            "vars.opt is null",
            "length(vars.opt)",
        ] {
            let e = with_absent(bad).unwrap_err();
            assert!(
                e.0.starts_with("absent_unguarded: vars.opt is absent"),
                "{bad}: {}",
                e.0
            );
            assert_eq!(e.category(), "absent value");
        }
        // Without the declaration it stays an undefined name.
        let e = with_absent("vars.nope ?? 1").unwrap_err();
        assert!(e.0.contains("undefined variable"), "{}", e.0);
    }

    #[test]
    fn unguarded_optional_references_are_found_from_the_text() {
        let opt = |n: &str| n == "o" || n == "p";
        let find = |src: &str| unguarded_optional_ref(&parse_expr(src).unwrap(), &opt);
        for ok in [
            "vars.o ?? 1",
            "vars.o.a[0] ?? vars.p ?? 2",
            "defined(vars.o)",
            "defined(vars.o.k) && vars.o.k == 1",
            "defined(vars.o) && defined(vars.p) && vars.o == vars.p",
            "!defined(vars.o) || vars.o == 1",
            "vars.x == 1",
            "(vars.o ?? 1) == 1 && vars.x",
        ] {
            assert_eq!(find(ok), None, "{ok}");
        }
        for (bad, name) in [
            ("vars.o", "o"),
            ("vars.o == 1", "o"),
            ("vars.o ?? vars.p", "p"),
            ("(vars.o == 1) ?? false", "o"),
            ("vars.o == 1 && defined(vars.o)", "o"),
            ("defined(vars.o) && vars.p == 1", "p"),
            ("defined(vars.o) || vars.o == 1", "o"),
            ("!(defined(vars.o) && true) || vars.o", "o"),
            ("(defined(vars.o) && true) && vars.o", "o"),
            ("vars.x in vars.o", "o"),
            ("length(vars.o.k) > 0", "o"),
        ] {
            assert_eq!(find(bad).as_deref(), Some(name), "{bad}");
        }
    }

    #[test]
    fn structured_references_read_maps_lists_item_and_template() {
        assert_eq!(e0v("vars.vhosts[0].server_name"), s("a.example"));
        assert_eq!(e0v("vars.vhosts[1][\"port\"]"), Value::Int(8080));
        assert_eq!(e0v("vars.limits.nofile"), Value::Int(1024));
        assert_eq!(e0v("vars.limits[\"nofile\"]"), Value::Int(1024));
        assert_eq!(e0v("vars.limits[\"with space\"]"), Value::Int(1));
        assert_eq!(e0v("vars.limits.null_v"), Value::Null);
        assert_eq!(e0v("item.name"), s("web"));
        assert_eq!(e0v("item.ports[1]"), Value::Int(443));
        assert_eq!(e0v("template.backends[1].addr"), s("192.0.2.2"));
        assert_eq!(e0v("vars.uni[\"キー\"]"), s("値"));
        assert_eq!(e0v("vars.uni.é"), Value::Int(1));
        // Whitespace inside a subscript is fine; the tree is the same.
        assert_eq!(e0v("vars.vhosts[ 0 ][ \"port\" ]"), Value::Int(80));
        // Unknown stays Unknown through a chain, with its reason.
        let u = e0("vars.u[0].x").unwrap();
        assert!(u.val.is_none());
        assert_eq!(
            u.reason.as_ref().map(|r| r.reason.code()),
            Some("register_not_run")
        );
    }

    #[test]
    fn missing_keys_and_indexes_are_errors_not_null() {
        let m = e0err("vars.limits.nope");
        assert!(m.starts_with("missing_key"), "{m}");
        assert_eq!(ExprError(m).category(), "missing key");
        let m = e0err("vars.list[3]");
        assert!(m.starts_with("index_out_of_range"), "{m}");
        assert_eq!(ExprError(m).category(), "index out of range");
        assert!(e0err("vars.empty_list[0]").starts_with("index_out_of_range"));
        assert!(e0err("vars.empty_map.x").starts_with("missing_key"));
        // An Absent value is not comparable, not even with null.
        assert!(e0err("vars.limits.nope == null").starts_with("missing_key"));
        assert!(e0err("vars.limits.nope is null").starts_with("missing_key"));
        assert!(e0err("!vars.limits.nope").starts_with("missing_key"));
        assert!(e0err("length(vars.limits.nope) > 0").starts_with("missing_key"));
        // Absent stays Absent along the chain.
        assert!(e0err("vars.limits.nope.deeper[0]").starts_with("missing_key"));
    }

    #[test]
    fn wrong_kind_of_subscript_is_a_type_error() {
        for src in [
            "vars.n.x",
            "vars.n[0]",
            "vars.s[0]",
            "vars.nul.x",
            "vars.t[\"a\"]",
            "vars.limits[0]",
            "vars.list.x",
            "vars.list[\"0\"]",
            "item.name.first",
        ] {
            let m = e0err(src);
            assert!(m.starts_with("type_error"), "{src}: {m}");
            assert_eq!(ExprError(m).category(), "type error");
        }
    }

    #[test]
    fn invalid_subscripts_are_parse_errors() {
        for src in [
            "vars.list[-1]",
            "vars.list[1.5]",
            "vars.list[vars.n]",
            "vars.list[true]",
            "vars.list[]",
            "vars.list[0",
            "vars.list[0] .x",
            "vars.list[0]. x",
            "vars.list[0]..x",
            "vars.list[0].0",
        ] {
            assert!(parse_expr(src).is_err(), "{src}");
        }
        assert_eq!(
            parse_expr("vars.list[vars.n]").unwrap_err().category(),
            "invalid subscript"
        );
        // A subscript needs a reference before it.
        for src in [
            "(vars.list)[0]",
            "\"abc\"[0]",
            "length(vars.list)[0]",
            "[0]",
        ] {
            assert!(parse_expr(src).is_err(), "{src}");
        }
    }

    #[test]
    fn registers_field_by_name_or_subscript_is_the_same_reference() {
        let a = format!("{:?}", parse_expr("registers.r.stdout").unwrap());
        let b = format!("{:?}", parse_expr("registers.r[\"stdout\"]").unwrap());
        assert_eq!(a, b);
        assert!(parse_expr("registers.r").is_err());
        assert!(parse_expr("registers.r[0]").is_err());
        // The incomplete-output rule applies to the subscript form too.
        let mut regs = BTreeMap::new();
        let mut m = BTreeMap::new();
        m.insert("stdout".to_string(), EvalVal::known(s("partial")));
        m.insert(
            "stdout_complete".to_string(),
            EvalVal::known(Value::Bool(false)),
        );
        regs.insert("r".to_string(), m);
        let sc = Scope {
            vars: None,
            absent_vars: None,
            facts: None,
            registers: Some(&regs),
            resources: None,
            item: None,
            result: None,
            template: None,
            unresolved: None,
        };
        let e = eval_expr(&parse_expr("registers.r[\"stdout\"]").unwrap(), &sc).unwrap_err();
        assert!(e.0.contains("incomplete"), "{}", e.0);
    }

    #[test]
    fn in_tests_list_elements_map_keys_and_substrings() {
        let b = |src: &str| e0v(src).as_bool().unwrap();
        assert!(b("\"b\" in vars.list"));
        assert!(!b("\"z\" in vars.list"));
        assert!(b("\"z\" not in vars.list"));
        assert!(b("2 in vars.ints"));
        assert!(
            b("2.0 in vars.ints"),
            "integer and float compare numerically"
        );
        assert!(!b("\"a\" in vars.empty_list"));
        assert!(b("\"nofile\" in vars.limits"));
        assert!(!b("\"nope\" in vars.limits"));
        assert!(b("\"nope\" not in vars.limits"));
        assert!(b("\"World\" in vars.s"));
        assert!(!b("\"world\" in vars.s"));
        assert!(b("\"\" in vars.s"));
        assert!(b("\"キー\" in vars.uni"));
        // `in` binds tighter than `&&` and looser than `??`.
        assert!(b("\"a\" in vars.list && \"x\" not in vars.list"));
        assert!(b("\"q\" in vars.limits.nope ?? \"q\""));
    }

    #[test]
    fn in_has_no_implicit_conversion() {
        for src in [
            "\"1\" in vars.ints",
            "1 in vars.list",
            "1 in vars.limits",
            "1 in vars.s",
            "\"a\" in vars.n",
            "\"a\" in vars.nul",
            "\"a\" in vars.t",
            // Every element must be comparable, wherever the match is.
            "1 in vars.mixed",
            "\"1\" in vars.mixed",
        ] {
            let m = e0err(src);
            assert!(m.starts_with("type_error"), "{src}: {m}");
        }
        // The text alone shows these at parse time.
        for src in [
            "1 in \"abc\"",
            "\"a\" in 5",
            "\"a\" in true",
            "\"a\" in null",
        ] {
            let e = parse_expr(src).unwrap_err();
            assert_eq!(e.category(), "type error", "{src}: {}", e.0);
        }
    }

    #[test]
    fn coalesce_gives_the_first_value_that_is_neither_absent_nor_null() {
        assert_eq!(e0v("vars.limits.nope ?? 7"), Value::Int(7));
        assert_eq!(e0v("vars.limits.null_v ?? 7"), Value::Int(7));
        assert_eq!(e0v("vars.nul ?? \"d\""), s("d"));
        assert_eq!(e0v("vars.limits.nofile ?? 7"), Value::Int(1024));
        assert_eq!(e0v("vars.list[9] ?? vars.list[0]"), s("a"));
        assert_eq!(e0v("vars.limits.a ?? vars.limits.b ?? 3"), Value::Int(3));
        assert_eq!(e0v("vars.nul ?? null"), Value::Null);
        // The right side is evaluated only when needed.
        assert_eq!(e0v("vars.n ?? vars.undefined_name"), Value::Int(5));
        // false and 0 and "" are values, not missing.
        assert_eq!(e0v("false ?? true"), Value::Bool(false));
        assert_eq!(e0v("0 ?? 1"), Value::Int(0));
        // Unknown on the left is Unknown, not the default.
        let u = e0("vars.u ?? 1").unwrap();
        assert!(u.val.is_none());
        assert_eq!(u.reason.unwrap().known_after.as_deref(), Some("producer"));
        // An error on the left stays an error.
        assert!(e0err("vars.n.x ?? 1").starts_with("type_error"));
        assert!(e0err("vars.undefined_name ?? 1").contains("undefined variable"));
        // Absent all the way is still Absent, so it is an error when used.
        assert!(e0err("vars.limits.a ?? vars.limits.b").starts_with("missing_key"));
    }

    #[test]
    fn defined_is_false_only_for_absent() {
        let b = |src: &str| e0v(src).as_bool().unwrap();
        assert!(b("defined(vars.limits.nofile)"));
        assert!(b("defined(vars.limits.null_v)"), "null is defined");
        assert!(!b("defined(vars.limits.nope)"));
        assert!(!b("defined(vars.list[3])"));
        assert!(b("defined(vars.list[2])"));
        assert!(b("defined(item.name)"));
        assert!(!b("defined(item.nope)"));
        assert!(b("!defined(vars.limits.nope)"));
        assert!(
            e0("defined(vars.u)").unwrap().val.is_none(),
            "Unknown stays Unknown"
        );
        // An undeclared variable is an error, not undefined-false.
        assert!(e0err("defined(vars.undefined_name)").contains("undefined variable"));
        // A wrong subscript is a type error even inside defined().
        assert!(e0err("defined(vars.n.x)").starts_with("type_error"));
        // defined() takes a reference.
        for src in [
            "defined(1)",
            "defined(\"vars.x\")",
            "defined(vars.n == 1)",
            "defined()",
        ] {
            assert_eq!(
                parse_expr(src).unwrap_err().category(),
                "type error",
                "{src}"
            );
        }
    }

    #[test]
    fn is_null_tests_null_only() {
        let b = |src: &str| e0v(src).as_bool().unwrap();
        assert!(b("vars.nul is null"));
        assert!(!b("vars.nul is not null"));
        assert!(!b("vars.n is null"));
        assert!(b("vars.limits.null_v is null"));
        assert!(e0("vars.u is null").unwrap().val.is_none());
        assert!(parse_expr("vars.n is 1").is_err());
        assert!(parse_expr("vars.n is not").is_err());
    }

    #[test]
    fn functions_have_closed_types() {
        assert_eq!(e0v("length(vars.list)"), Value::Int(3));
        assert_eq!(e0v("length(vars.limits)"), Value::Int(3));
        assert_eq!(e0v("length(vars.empty_list)"), Value::Int(0));
        assert_eq!(
            e0v("length(\"キー\")"),
            Value::Int(2),
            "Unicode scalar values"
        );
        assert_eq!(e0v("lower(vars.s)"), s("  hello world  "));
        assert_eq!(e0v("upper(\"é\")"), s("É"));
        assert_eq!(e0v("trim(vars.s)"), s("Hello World"));
        assert_eq!(
            e0v("starts_with(trim(vars.s), \"Hello\")"),
            Value::Bool(true)
        );
        assert_eq!(e0v("ends_with(vars.s, \"x\")"), Value::Bool(false));
        assert_eq!(
            e0v("keys(vars.limits)"),
            crate::yaml::parse_yaml("[nofile, null_v, with space]").unwrap()
        );
        assert_eq!(e0v("length(values(vars.limits))"), Value::Int(3));
        assert_eq!(e0v("length(items(vars.limits))"), Value::Int(3));
        assert_eq!(e0v("length(keys(vars.empty_map))"), Value::Int(0));
        assert_eq!(e0v("\"nofile\" in keys(vars.limits)"), Value::Bool(true));
        // Run-time type errors (the value's type is not in the text).
        for src in [
            "length(vars.n)",
            "length(vars.nul)",
            "lower(vars.n)",
            "upper(vars.list)",
            "trim(vars.t)",
            "starts_with(vars.n, \"a\")",
            "ends_with(vars.s, vars.n)",
            "keys(vars.list)",
            "values(vars.s)",
            "items(vars.n)",
        ] {
            assert!(e0err(src).starts_with("type_error"), "{src}");
        }
        // Parse-time: unknown functions, arity, literal argument types.
        assert_eq!(
            parse_expr("exec(\"ls\")").unwrap_err().category(),
            "unknown function"
        );
        assert_eq!(
            parse_expr("lookup(\"file\", \"/etc/passwd\")")
                .unwrap_err()
                .category(),
            "unknown function"
        );
        assert!(parse_expr("length()").is_err());
        assert!(parse_expr("length(vars.a, vars.b)").is_err());
        assert!(parse_expr("starts_with(vars.s)").is_err());
        for src in [
            "length(5)",
            "lower(1)",
            "keys(\"a\")",
            "trim(true)",
            "upper(null)",
        ] {
            assert_eq!(
                parse_expr(src).unwrap_err().category(),
                "type error",
                "{src}"
            );
        }
        // Unknown arguments give Unknown.
        assert!(e0("length(vars.u)").unwrap().val.is_none());
        assert!(e0("starts_with(\"a\", vars.u)").unwrap().val.is_none());
    }

    #[test]
    fn version_compare_is_numeric_per_part() {
        let b = |src: &str| e0v(src).as_bool().unwrap();
        assert!(b("version_compare(\"1.24.0\", \">=\", \"1.9\")"));
        assert!(b("version_compare(\"1.10\", \">\", \"1.9\")"));
        assert!(b("version_compare(\"1.0\", \"==\", \"1\")"));
        assert!(b("version_compare(\"2\", \"!=\", \"2.0.1\")"));
        assert!(b("version_compare(\"0.9\", \"<\", \"1\")"));
        assert!(b("version_compare(\"3.1\", \"<=\", \"3.1.0\")"));
        for src in [
            "version_compare(\"1.2-3\", \"<\", \"2\")",
            "version_compare(\"\", \"<\", \"2\")",
            "version_compare(\"1..2\", \"<\", \"2\")",
            "version_compare(\"v1\", \"<\", \"2\")",
            "version_compare(\"1.2\", \"<\", \"1.2.\")",
            "version_compare(\"1234567890123456789\", \"<\", \"2\")",
        ] {
            let m = e0err(src);
            assert!(m.starts_with("invalid_version"), "{src}: {m}");
        }
        // The operator is a literal from the closed list.
        for src in [
            "version_compare(\"1\", \"=~\", \"2\")",
            "version_compare(\"1\", vars.s, \"2\")",
            "version_compare(1, \"<\", \"2\")",
        ] {
            assert_eq!(
                parse_expr(src).unwrap_err().category(),
                "type error",
                "{src}"
            );
        }
        assert!(e0err("version_compare(vars.n, \"<\", \"2\")").starts_with("type_error"));
    }

    #[test]
    fn no_truthiness_and_no_implicit_conversion() {
        let vars = e0_vars();
        let sc = scope_with(&vars);
        for src in [
            "vars.list",
            "vars.s",
            "vars.n",
            "length(vars.list)",
            "vars.limits.nofile",
        ] {
            let e = parse_expr(src).unwrap();
            let r = eval_boolean(&e, &sc).unwrap_err();
            assert!(
                r.0.contains("boolean expression required"),
                "{src}: {}",
                r.0
            );
        }
        assert!(e0err("\"8080\" == vars.vhosts[1].port").contains("cannot compare"));
        assert!(e0err("vars.n == \"5\"").contains("cannot compare"));
        assert!(e0err("vars.vhosts[0] == vars.vhosts[1]").contains("cannot compare"));
        assert!(e0err("vars.list < vars.list").contains("ordering"));
        assert_eq!(e0v("length(vars.list) > 0"), Value::Bool(true));
        // -0.0 equals 0 numerically; floats keep ordinary ordering.
        assert_eq!(e0v("vars.f == 0"), Value::Bool(true));
        assert_eq!(e0v("vars.f < 0.5"), Value::Bool(true));
    }

    #[test]
    fn reserved_and_bare_names_are_refused() {
        // v1.18.0 W1: `resources.<id>.<field>` is a reference now (below);
        // `outputs` stays reserved.
        let src = "outputs.app.web.addr";
        let e = parse_expr(src).unwrap_err();
        assert!(e.0.starts_with("reserved_namespace"), "{src}: {}", e.0);
        assert_eq!(e.category(), "reserved namespace");
        assert!(parse_expr(&format!("defined({src})")).is_err());
        assert!(parse_expr(&format!("{src} ?? 1")).is_err());
        // v1.18.0 W1: `resources.<id>.<field>` (closed fields) and the
        // bracket form name the same reference; nothing follows the field.
        let mut refs = BTreeSet::new();
        parse_expr("resources.web.status == \"failed\" || resources.web[\"changed\"]")
            .unwrap()
            .resource_refs(&mut refs);
        assert_eq!(refs.into_iter().collect::<Vec<_>>(), vec!["web"]);
        for (src, want) in [
            ("resources.web.outputs", "unknown_field"),
            ("resources.web", "invalid resource reference"),
            ("resources", "invalid resource reference"),
            ("resources.web.status.x", "invalid resource reference"),
            ("resources.web.status[0]", "type_error"),
        ] {
            let e = parse_expr(src).unwrap_err();
            assert!(e.0.contains(want), "{src}: {}", e.0);
        }
        // Without resource results in the scope (audit, approval paths): an
        // error, never a value.
        let e = parse_expr("resources.web.changed").unwrap();
        assert!(eval_boolean(&e, &Scope::empty()).is_err());
        // v1.18.0 F3: `probes.<name>.<field>` is a reference now (the model
        // checks the name and field against the declarations); a bare
        // `probes` or `probes.<name>` is still not a value.
        let mut refs = BTreeSet::new();
        parse_expr("probes.data_dir.empty")
            .unwrap()
            .probe_refs(&mut refs);
        assert_eq!(refs.into_iter().collect::<Vec<_>>(), vec!["data_dir.empty"]);
        for src in ["probes", "probes.data_dir"] {
            let e = parse_expr(src).unwrap_err();
            assert!(e.0.contains("probe reference"), "{src}: {}", e.0);
        }
        for src in ["in", "not", "is", "foo", "foo[0]", "length", "vars"] {
            assert!(parse_expr(src).is_err(), "{src}");
        }
    }

    #[test]
    fn sensitive_values_propagate_and_are_not_echoed() {
        let sens = |src: &str| e0(src).unwrap().sensitive;
        assert!(sens("vars.secret.db_password"));
        assert!(sens("\"x\" in vars.secret.list"));
        assert!(sens("vars.secret_s in vars.list"));
        assert!(sens("length(vars.secret.list)"));
        assert!(sens("defined(vars.secret.nope)"));
        assert!(
            sens("vars.secret.nope ?? \"d\""),
            "the default reveals the key was absent"
        );
        assert!(sens("lower(vars.secret_s)"));
        assert!(sens("keys(vars.secret)"));
        assert!(!sens("vars.limits.nope ?? \"d\""));
        for src in [
            "vars.secret.nope",
            "vars.secret.list[5]",
            "vars.secret.db_password.x",
            "vars.secret.db_password[0]",
            "vars.secret.db_password == 1",
            "1 in vars.secret.list",
            "length(vars.secret.db_password) == \"x\"",
            "version_compare(vars.secret.db_password, \"<\", \"1\")",
            "vars.secret.db_password in vars.ints",
        ] {
            let m = e0err(src);
            assert!(!m.contains("SENTINEL"), "{src}: {m}");
            assert!(
                !m.contains("nope"),
                "{src}: the key is not echoed for a sensitive map: {m}"
            );
            let c = ExprError(m).category();
            assert!(!c.contains("SENTINEL") && !c.contains("nope"), "{c}");
        }
    }

    #[test]
    fn evaluation_step_limit_boundary() {
        let vars = e0_vars();
        let sc = scope_with(&vars);
        // `true && true` visits 3 nodes.
        let e = parse_expr("true && true").unwrap();
        assert!(eval_expr_with_limit(&e, &sc, 3).is_ok());
        let m = eval_expr_with_limit(&e, &sc, 2).unwrap_err();
        assert!(m.0.starts_with("evaluation_limit"), "{}", m.0);
        assert_eq!(m.category(), "evaluation limit");
        // `in` counts the list elements it compares: 3 nodes + 3 elements.
        let e = parse_expr("\"c\" in vars.list").unwrap();
        assert!(eval_expr_with_limit(&e, &sc, 6).is_ok());
        assert!(eval_expr_with_limit(&e, &sc, 5).is_err());
        // A large list hits the default limit.
        let mut big = BTreeMap::new();
        big.insert(
            "l".to_string(),
            EvalVal::known(Value::List(vec![Value::Int(0); MAX_EVAL_STEPS])),
        );
        let e = parse_expr("1 in vars.l").unwrap();
        let r = eval_expr(&e, &scope_with(&big)).unwrap_err();
        assert!(r.0.starts_with("evaluation_limit"), "{}", r.0);
        let mut ok = BTreeMap::new();
        ok.insert(
            "l".to_string(),
            EvalVal::known(Value::List(vec![Value::Int(0); MAX_EVAL_STEPS - 3])),
        );
        assert!(eval_expr(&e, &scope_with(&ok)).is_ok());
    }

    #[test]
    fn reference_chain_depth_limit() {
        let chain = |n: usize| format!("vars.m{}", ".k".repeat(n - 1));
        // vars.<name> plus 31 more keys is a chain of 32 accessors with the name.
        assert!(parse_expr(&chain(32)).is_ok());
        assert_eq!(
            parse_expr(&chain(34)).unwrap_err().category(),
            "expression too deep"
        );
        let subs = |n: usize| format!("vars.m{}", "[0]".repeat(n));
        assert!(parse_expr(&subs(32)).is_ok());
        assert_eq!(
            parse_expr(&subs(33)).unwrap_err().category(),
            "expression too deep"
        );
        // Function arguments count as nesting.
        let nested = |n: usize| format!("{}vars.s{}", "lower(".repeat(n), ")".repeat(n));
        assert!(parse_expr(&nested(32)).is_ok());
        assert_eq!(
            parse_expr(&nested(33)).unwrap_err().category(),
            "expression too deep"
        );
        on_small_stack(|| {
            assert!(parse_expr(&"lower(".repeat(1000)).is_err());
            assert!(parse_expr(&"[0]".repeat(1000)).is_err());
            assert!(parse_expr(&format!("vars.m{}", "[0]".repeat(1300))).is_err());
            let long = format!("vars.m{}", ".k".repeat(2000));
            assert!(parse_expr(&long).is_err());
        });
    }

    #[test]
    fn static_types_from_declared_variables() {
        let types = |n: &str| match n {
            "port" => Some("integer"),
            "name" => Some("string"),
            "list" => Some("list"),
            "m" => Some("map"),
            _ => None,
        };
        let check = |src: &str| check_static_types(&parse_expr(src).unwrap(), &types);
        for bad in [
            "lower(vars.port)",
            "\"a\" in vars.port",
            "vars.port in vars.name",
            "1 in vars.m",
            "keys(vars.list)",
            "length(vars.port) > 0",
            "version_compare(vars.port, \"<\", \"2\")",
            "true && lower(vars.port) == \"x\"",
        ] {
            assert_eq!(check(bad).unwrap_err().category(), "type error", "{bad}");
        }
        for good in [
            "lower(vars.name)",
            "\"a\" in vars.list",
            "vars.port in vars.list",
            "\"k\" in vars.m",
            "keys(vars.m)",
            "length(vars.list) > 0",
            "lower(vars.m.k)",    // the type of a map value is not static
            "lower(vars.other)",  // undeclared types are left to run time
            "vars.port == \"x\"", // pre-E0 operators keep run-time checks
        ] {
            assert!(check(good).is_ok(), "{good}");
        }
    }

    #[test]
    fn existing_syntax_parses_to_the_same_tree() {
        // The trees of the pre-E0 forms are unchanged (no Path wrapper), so
        // every existing visitor sees what it saw before.
        let dbg = |s: &str| format!("{:?}", parse_expr(s).unwrap());
        assert_eq!(dbg("vars.x"), "Var(\"x\")");
        assert_eq!(dbg("facts.os.family"), "Fact([\"os\", \"family\"])");
        assert_eq!(
            dbg("registers.r.exit_code"),
            "Register(\"r\", \"exit_code\")"
        );
        assert_eq!(dbg("result.stdout"), "ResultField(\"stdout\")");
        assert_eq!(dbg("template.n"), "TemplateVar(\"n\")");
        assert_eq!(dbg("item"), "Item");
        // Accepted before and now with the same value.
        for (src, want) in [
            ("1 < 2 && !(\"a\" == \"b\") || false", Value::Bool(true)),
            ("vars.n >= 5", Value::Bool(true)),
            ("vars.s != \"x\"", Value::Bool(true)),
            ("null == null", Value::Bool(true)),
            ("'single' == \"single\"", Value::Bool(true)),
            ("1e3 == 1000", Value::Bool(true)),
        ] {
            assert_eq!(e0v(src), want, "{src}");
        }
        // Rejected before and still rejected.
        for src in [
            "a < b < c",
            "vars..x",
            "vars.x.",
            "x",
            "vars",
            "registers.r",
            "result",
            "template",
            "1 = 1",
            "1 & 2",
            "$x",
            "\"open",
        ] {
            assert!(parse_expr(src).is_err(), "{src}");
        }
        // `vars.a.b` used to be refused; it is now a map read.
        assert_eq!(e0v("vars.limits.nofile"), Value::Int(1024));
    }

    /// Old and new parsers agree on randomly generated pre-E0 expressions:
    /// same acceptance and the same value. The old evaluator is the binary
    /// left-nested `&&`/`||` that E0 replaced; it is re-implemented here as
    /// a reference model over the new tree.
    #[test]
    fn random_pre_e0_expressions_keep_their_meaning() {
        fn reference(e: &Expr, sc: &Scope) -> Result<EvalVal, ExprError> {
            match e {
                Expr::And(items) | Expr::Or(items) => {
                    let and = matches!(e, Expr::And(_));
                    let mut acc = reference(&items[0], sc)?;
                    if !matches!(acc.val, None | Some(Value::Bool(_))) {
                        return err("non-boolean");
                    }
                    for it in &items[1..] {
                        acc = match (and, acc.val.clone()) {
                            (true, Some(Value::Bool(false))) => acc,
                            (false, Some(Value::Bool(true))) => acc,
                            (_, l) => {
                                let r = reference(it, sc)?;
                                let sensitive = acc.sensitive || r.sensitive;
                                let v = match (l, r.val) {
                                    (_, Some(ref x)) if !matches!(x, Value::Bool(_)) => {
                                        return err("non-boolean")
                                    }
                                    (_, Some(Value::Bool(b))) if b != and => Some(Value::Bool(b)),
                                    (None, _) | (_, None) => None,
                                    (Some(_), Some(b)) => Some(b),
                                };
                                EvalVal {
                                    val: v,
                                    sensitive,
                                    reason: None,
                                }
                            }
                        };
                    }
                    Ok(acc)
                }
                Expr::Not(a) => {
                    let v = reference(a, sc)?;
                    match v.val {
                        None => Ok(v),
                        Some(Value::Bool(b)) => Ok(EvalVal::with(Value::Bool(!b), v.sensitive)),
                        _ => err("non-boolean"),
                    }
                }
                other => eval_expr(other, sc),
            }
        }
        // A tiny deterministic generator (no external crates).
        struct Rng(u64);
        impl Rng {
            fn next(&mut self, n: u64) -> u64 {
                self.0 ^= self.0 << 13;
                self.0 ^= self.0 >> 7;
                self.0 ^= self.0 << 17;
                self.0 % n
            }
        }
        fn gen(r: &mut Rng, d: u32) -> String {
            let atoms = [
                "true",
                "false",
                "vars.t",
                "vars.u",
                "vars.n",
                "vars.s",
                "1",
                "2.5",
                "\"a\"",
                "null",
                "vars.secret_s",
            ];
            if d == 0 {
                return atoms[r.next(atoms.len() as u64) as usize].to_string();
            }
            match r.next(6) {
                0 => format!("{} && {}", gen(r, d - 1), gen(r, d - 1)),
                1 => format!("{} || {}", gen(r, d - 1), gen(r, d - 1)),
                2 => format!("!{}", gen(r, d - 1)),
                3 => format!("({})", gen(r, d - 1)),
                4 => {
                    let ops = ["==", "!=", "<", "<=", ">", ">="];
                    format!(
                        "{} {} {}",
                        atoms[r.next(atoms.len() as u64) as usize],
                        ops[r.next(6) as usize],
                        atoms[r.next(atoms.len() as u64) as usize]
                    )
                }
                _ => atoms[r.next(atoms.len() as u64) as usize].to_string(),
            }
        }
        let vars = e0_vars();
        let sc = scope_with(&vars);
        let mut rng = Rng(0x5eed_e0e0_1234_5678);
        let mut checked = 0;
        for _ in 0..3000 {
            let src = gen(&mut rng, 4);
            let Ok(e) = parse_expr(&src) else { continue };
            let new = eval_expr(&e, &sc);
            let old = reference(&e, &sc);
            match (&new, &old) {
                (Ok(a), Ok(b)) => {
                    assert_eq!(a.val, b.val, "{src}");
                    assert_eq!(a.sensitive, b.sensitive, "{src}");
                }
                (Err(_), Err(_)) => {}
                _ => panic!(
                    "{src}: new {:?} old {:?}",
                    new.map(|v| v.val),
                    old.map(|v| v.val)
                ),
            }
            checked += 1;
        }
        assert!(checked > 1000, "{checked}");
    }

    #[test]
    fn jinja_tags_are_found_with_their_position() {
        let at = |s: &str| unsupported_template_tag(s).map(|t| (t.opener, t.line, t.column));
        assert_eq!(at("{% if x %}a{% endif %}"), Some(("{%", 1, 1)));
        assert_eq!(at("a = 1\nb {# note #}\n"), Some(("{#", 2, 3)));
        assert_eq!(at("x={{ vars.a }} {%- raw -%}"), Some(("{%", 1, 16)));
        assert_eq!(
            at("\u{e9} {% x %}"),
            Some(("{%", 1, 3)),
            "columns count characters"
        );
        // Inside an interpolation the opener is expression text, not a tag.
        assert_eq!(at("{{ \"{%\" }} raw {{ \"%}\" }}"), None);
    }

    #[test]
    fn text_that_only_contains_an_opener_is_not_a_tag() {
        for s in [
            "plain text",
            "len=${#arr[@]} args=${#} end #}", // shell length expansions
            "config :app, key: {%{a: 1}, :b}", // no closing %}
            "{%}",                             // the closer overlaps the opener
            "\\{{ literal }} and {# never closed",
            "{{ unterminated",
            "100%} done {",
        ] {
            assert_eq!(unsupported_template_tag(s), None, "{s:?}");
        }
    }

    #[test]
    fn a_tag_is_paired_with_its_own_closer() {
        let at = |s: &str| unsupported_template_tag(s).map(|t| (t.opener, t.line, t.column));
        // A closer inside an interpolation is expression text, not a closer.
        assert_eq!(at("{%{a: 1}} {{ \"%}\" }}"), None);
        assert_eq!(at("{#x {{ \"#}\" }}"), None);
        // A closer of the other kind does not close an opener.
        assert_eq!(at("{%{a: 1}} and {# c"), None);
        assert_eq!(at("{% x #}"), None);
        assert_eq!(at("{# x %}"), None);
        // An opener with another opener of its kind before any closer is not
        // a tag; the opener that has a closer is, and it is the one reported.
        assert_eq!(at("{%{a: 1}, :b}\nok {% if x %}"), Some(("{%", 2, 4)));
        assert_eq!(at("{# a\n{# b #}"), Some(("{#", 2, 1)));
        // A tag may span lines and may carry whitespace control.
        assert_eq!(at("a\n{%-\n if x\n -%}"), Some(("{%", 2, 1)));
        // A string literal inside the tag may contain an interpolation opener.
        assert_eq!(at("{% if x == \"{{\" %}"), Some(("{%", 1, 1)));
        assert_eq!(at("{% if x == \"{{ a }}\" %}"), Some(("{%", 1, 1)));
        // An unterminated interpolation earlier in the body hides nothing: it
        // is the expression parser's error, and the later tag is still found.
        assert_eq!(at("{{ oops\n{% if x %}"), Some(("{%", 2, 1)));
        // Overlap: the closer must start after the opener.
        assert_eq!(at("{%}"), None);
        assert_eq!(at("{%%}"), Some(("{%", 1, 1)));
    }

    #[test]
    fn an_opener_without_a_closer_stays_plain_text() {
        // Documented behavior: text such as an Elixir map in a tuple, a Perl
        // hash dereference or a lone `{#` is published as written.
        for s in [
            "x = [{%{id: 1}, 2}]",
            "foo({%h})",
            "{# unterminated",
            "{% unterminated",
            "a %} b {% c",
            "a #} b {# c",
        ] {
            assert_eq!(unsupported_template_tag(s), None, "{s:?}");
        }
    }

    #[test]
    fn the_description_names_the_fix_and_no_template_text() {
        let t = unsupported_template_tag("secret-word {% if x %}").unwrap();
        let d = t.describe();
        assert!(
            d.starts_with("line 1, column 13: `{% ... %}` is a Jinja statement tag"),
            "{d}"
        );
        assert!(d.contains("write {{ \"{%\" }} for a literal `{%`"), "{d}");
        assert!(!d.contains("secret-word"), "{d}");
    }

    // ---- M-1: references borrow; size-dependent work is charged to a total
    // budget per load / run ----

    fn big_vars() -> BTreeMap<String, EvalVal> {
        let mut vars = BTreeMap::new();
        vars.insert(
            "big".to_string(),
            EvalVal::known(Value::List(vec![Value::Int(0); 1_000_000])),
        );
        let mut m = BTreeMap::new();
        for i in 0..50_000 {
            m.insert(format!("k{i}"), Value::Int(i));
        }
        vars.insert("map".to_string(), EvalVal::known(Value::Map(m)));
        let mid: BTreeMap<String, Value> = (0..8_000)
            .map(|i| (format!("k{i}"), Value::Int(i)))
            .collect();
        vars.insert("mid".to_string(), EvalVal::known(Value::Map(mid)));
        vars.insert(
            "s".to_string(),
            EvalVal::known(Value::Str("a".repeat(80_000))),
        );
        vars
    }

    fn eval_in(vars: &BTreeMap<String, EvalVal>, src: &str) -> Result<EvalVal, ExprError> {
        eval_expr(&parse_expr(src).unwrap(), &scope_with(vars))
    }

    #[test]
    fn a_reference_costs_the_same_whatever_the_size_of_the_value() {
        let vars = big_vars();
        // A budget of 100 units: none of these copies or scans the large
        // values, so each needs only a handful of steps.
        for src in [
            "length(vars.big) == 1000000",
            "vars.big[999999] == 0",
            "!defined(vars.big[1000000])",
            "(vars.big[5000000] ?? 7) == 7",
            "length(vars.map) == 50000",
            "\"k49999\" in vars.map",
            "vars.map.k123 == 123",
            "vars.map[\"nope\"] ?? 1 == 1",
        ] {
            let r = with_eval_budget_of(100, || eval_in(&vars, src));
            assert_eq!(
                r.unwrap_or_else(|e| panic!("{src}: {e}")).val,
                Some(Value::Bool(true)),
                "{src}"
            );
        }
        // 10,000 references in one budget of 100,000 units.
        with_eval_budget_of(100_000, || {
            for _ in 0..10_000 {
                eval_in(&vars, "length(vars.big) > 0").unwrap();
            }
        });
    }

    #[test]
    fn size_dependent_work_is_charged_to_the_total_budget() {
        let vars = big_vars();
        for (src, needs) in [
            // Copying a large value out of the evaluator.
            ("vars.big", 1_000_001usize),
            // Scanning or copying a string of 80,000 bytes (10,000 units).
            ("length(vars.s) > 0", 10_000),
            ("lower(vars.s) == \"\"", 10_000),
            ("\"b\" in vars.s", 10_000),
            ("vars.s == \"a\"", 10_000),
            // Building a list from a map of 8,000 entries (8,000 steps and
            // 8,000 nodes copied).
            ("length(keys(vars.mid)) > 0", 16_000),
        ] {
            let e = with_eval_budget_of(needs / 2, || eval_in(&vars, src)).unwrap_err();
            assert!(e.0.starts_with("evaluation_limit:"), "{src}: {e}");
            assert!(e.0.contains("total"), "{src}: {e}");
            assert_eq!(e.category(), "evaluation limit", "{src}");
            with_eval_budget_of(needs * 4, || eval_in(&vars, src))
                .unwrap_or_else(|e| panic!("{src}: {e}"));
        }
        // `in` over a list charges the list and the needle per element.
        let mut v = BTreeMap::new();
        v.insert(
            "l".to_string(),
            EvalVal::known(Value::List(vec![Value::Str("x".repeat(80)); 5_000])),
        );
        let e = with_eval_budget_of(40_000, || {
            eval_in(&v, &format!("\"{}\" in vars.l", "y".repeat(80)))
        })
        .unwrap_err();
        assert!(e.0.contains("total"), "{e}");
    }

    #[test]
    fn the_total_budget_is_shared_sticky_and_closed_afterwards() {
        let vars = big_vars();
        with_eval_budget_of(30_000, || {
            // Nested budgets share the outer one.
            with_eval_budget(|| eval_in(&vars, "length(vars.s) > 0").unwrap());
            with_eval_budget(|| eval_in(&vars, "length(vars.s) > 0").unwrap());
            // The third scan passes the 30,000 units.
            let e = eval_in(&vars, "length(vars.s) > 0").unwrap_err();
            assert!(e.0.contains("total"), "{e}");
            // Once exhausted, even a tiny expression fails in that budget.
            let e = eval_in(&vars, "true").unwrap_err();
            assert!(e.0.contains("total"), "{e}");
            // Interpolation shares it too.
            assert!(eval_interpolated("x{{ true }}", &scope_with(&vars)).is_err());
        });
        // A new evaluation outside opens a fresh budget.
        assert_eq!(
            eval_in(&vars, "length(vars.s) > 0").unwrap().val,
            Some(Value::Bool(true))
        );
    }

    #[test]
    fn a_non_sole_interpolation_charges_the_text_it_copies() {
        let vars = big_vars();
        // "{{ vars.s }}" twice in one string copies 160,000 bytes of text
        // twice (out of the evaluator and into the result).
        let r = with_eval_budget_of(30_000, || {
            eval_interpolated("{{ vars.s }}-{{ vars.s }}", &scope_with(&vars))
        });
        assert!(r.unwrap_err().0.contains("total"));
        let r = with_eval_budget_of(100_000, || {
            eval_interpolated("{{ vars.s }}-{{ vars.s }}", &scope_with(&vars))
        });
        assert_eq!(
            r.unwrap().val.and_then(|v| v.as_str().map(str::len)),
            Some(160_001)
        );
    }

    #[test]
    fn borrowed_and_owned_paths_agree() {
        // A path over a borrowed variable and over an owned intermediate
        // value (items() builds one) read the same elements.
        let mut vars = BTreeMap::new();
        let mut m = BTreeMap::new();
        m.insert(
            "a".to_string(),
            Value::List(vec![Value::Int(1), Value::Int(2)]),
        );
        m.insert("b".to_string(), Value::Str("x".into()));
        vars.insert("m".to_string(), EvalVal::known(Value::Map(m)));
        for (src, want) in [
            ("vars.m.a[1] == 2", true),
            ("vars.m[\"b\"] == \"x\"", true),
            ("defined(vars.m.a[2])", false),
            ("(vars.m.c ?? 3) == 3", true),
        ] {
            assert_eq!(
                eval_in(&vars, src).unwrap().val,
                Some(Value::Bool(want)),
                "{src}"
            );
        }
        // A copied-out structured value equals the original.
        assert_eq!(
            eval_in(&vars, "vars.m.a").unwrap().val,
            Some(Value::List(vec![Value::Int(1), Value::Int(2)]))
        );
        let mut rv = BTreeMap::new();
        let mut reg = BTreeMap::new();
        reg.insert(
            "stdout".to_string(),
            EvalVal::known(Value::Str("ok\n".into())),
        );
        reg.insert(
            "stdout_complete".to_string(),
            EvalVal::known(Value::Bool(true)),
        );
        rv.insert("r".to_string(), reg);
        let sc = Scope {
            registers: Some(&rv),
            resources: None,
            ..Scope::empty()
        };
        let v = eval_expr(&parse_expr("registers.r.stdout").unwrap(), &sc).unwrap();
        assert_eq!(v.val, Some(Value::Str("ok\n".into())));
    }

    #[test]
    fn a_large_needle_is_charged_also_against_an_empty_list() {
        // RECHECK R-1: measuring the left side of `in` is work even when the
        // list is empty; before, it was charged 0 and repeated without limit.
        let mut vars = big_vars();
        vars.insert("e".to_string(), EvalVal::known(Value::List(vec![])));
        let e = with_eval_budget_of(5_000_000, || {
            for _ in 0..100 {
                eval_in(&vars, "vars.big in vars.e")?;
            }
            Ok::<(), ExprError>(())
        })
        .unwrap_err();
        assert!(e.0.contains("total"), "{e}");
        // One evaluation is charged at least the size of the needle.
        with_eval_budget_of(1_100_000, || {
            assert_eq!(
                eval_in(&vars, "vars.big in vars.e").unwrap().val,
                Some(Value::Bool(false))
            );
            assert!(eval_in(&vars, "vars.big in vars.e")
                .unwrap_err()
                .0
                .contains("total"));
        });
        // A needle larger than the budget left is refused without walking
        // all of it.
        let e = with_eval_budget_of(1_000, || eval_in(&vars, "vars.big in vars.e")).unwrap_err();
        assert!(e.0.contains("total"), "{e}");
    }

    #[test]
    fn measuring_a_value_stops_at_the_cap() {
        let big = Value::List(vec![Value::List(vec![Value::Int(0); 10]); 100_000]);
        // Uncapped: 1 + 100,000 x 11 nodes.
        assert_eq!(value_work(&big, usize::MAX), 1_100_001);
        // Capped: the outer list alone passes the cap, so nothing is walked
        // and the result is still above the cap.
        let w = value_work(&big, 50_000);
        assert!(w > 50_000, "{w}");
        assert!(w <= 1_100_001, "{w}");
        assert_eq!(value_work(&Value::List(vec![]), 0), 1);
    }

    // ---- M-2: finding the closing `}}` of every `{{` is linear ----

    #[test]
    fn close_table_matches_find_close_everywhere() {
        // A small deterministic generator over the characters that matter.
        let alphabet = ['{', '}', '"', '\'', '\\', 'a', ' '];
        let mut seed: u64 = 0x5eed_e0e0;
        for _ in 0..20_000 {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let len = (seed >> 58) as usize; // 0..64
            let chars: Vec<char> = (0..len)
                .map(|_| {
                    seed = seed
                        .wrapping_mul(6364136223846793005)
                        .wrapping_add(1442695040888963407);
                    alphabet[(seed >> 33) as usize % alphabet.len()]
                })
                .collect();
            let t = close_table(&chars);
            assert_eq!(t.len(), chars.len() + 2);
            for (i, got) in t.iter().enumerate() {
                assert_eq!(
                    *got,
                    find_close(&chars, i),
                    "{:?} at {i}",
                    chars.iter().collect::<String>()
                );
            }
        }
    }

    #[test]
    fn many_unclosed_openers_are_scanned_in_linear_time() {
        // 300,000 unclosed `{{`: one scan to the end per opener would be
        // about 1.4e11 character visits (hours); the table is one pass.
        let s = "{{ ".repeat(300_000);
        assert_eq!(unsupported_template_tag(&s), None);
        let s2 = format!("{}{{% x %}}", "{{ \" ".repeat(200_000));
        // Quotes inside the unclosed openers do not hide the real tag after
        // them (each `{{ " ` is 5 characters).
        let t = unsupported_template_tag(&s2).expect("the tag after the plain text");
        assert_eq!((t.opener, t.line, t.column), ("{%", 1, 1_000_001));
    }
}
