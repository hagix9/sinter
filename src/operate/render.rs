//! The one safe renderer of the approver CLI (ADR 0005 §10 M-5).
//!
//! Everything outside printable ASCII is shown escaped as `\u{…}`: every
//! control character, ANSI/OSC escape, carriage return, tab, bidi control,
//! zero-width character and any other non-ASCII character (so a look-alike
//! letter cannot pass for another); a backslash is shown as `\\`. Long lines
//! are wrapped with an explicit continuation marker. The output has a size
//! cap with a visible truncation mark, and a truncated rendering is never
//! signable (what the approver did not see cannot be approved).

/// Line width before wrapping.
pub const WIDTH: usize = 100;
/// Cap of one rendering.
pub const CAP: usize = 4 * 1024 * 1024;

/// Escape one line (no newline inside).
pub fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            ' '..='~' => out.push(c),
            other => out.push_str(&format!("\\u{{{:x}}}", other as u32)),
        }
    }
    out
}

/// A rendering in progress.
#[derive(Debug, Default)]
pub struct Renderer {
    out: String,
    truncated: bool,
}

impl Renderer {
    pub fn new() -> Renderer {
        Renderer::default()
    }

    fn push_raw(&mut self, line: &str) {
        if self.truncated {
            return;
        }
        if self.out.len() + line.len() + 1 > CAP {
            self.truncated = true;
            self.out
                .push_str("[... output truncated at the size cap: this content cannot be approved here ...]\n");
            return;
        }
        self.out.push_str(line);
        self.out.push('\n');
    }

    /// One logical line: escaped, then wrapped at [`WIDTH`] with `+| `
    /// continuation markers. `prefix` is shown before the first segment.
    pub fn line(&mut self, prefix: &str, text: &str) {
        let esc = escape(text);
        let pre = escape(prefix);
        if esc.len() + pre.len() <= WIDTH {
            self.push_raw(&format!("{}{}", pre, esc));
            return;
        }
        let mut rest = esc.as_str();
        let mut first = true;
        while !rest.is_empty() {
            let room = WIDTH
                .saturating_sub(if first { pre.len() } else { 4 })
                .max(16);
            let cut = rest.len().min(room);
            // `esc` is ASCII, so any byte index is a char boundary.
            let (seg, r) = rest.split_at(cut);
            if first {
                self.push_raw(&format!("{}{}", pre, seg));
            } else {
                self.push_raw(&format!("  +| {}", seg));
            }
            first = false;
            rest = r;
        }
    }

    /// A multi-line text (recipe, diff), every line numbered. `\r\n`, a lone
    /// `\r` and every other control character stay visible.
    pub fn block(&mut self, title: &str, text: &str) {
        self.line("", &format!("--- {} ({} bytes) ---", title, text.len()));
        for (i, l) in text.split('\n').enumerate() {
            self.line(&format!("{:5}| ", i + 1), l);
        }
        self.line("", &format!("--- end of {} ---", title));
    }

    pub fn truncated(&self) -> bool {
        self.truncated
    }

    pub fn finish(self) -> (String, bool) {
        (self.out, self.truncated)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_controls_bidi_zero_width_and_non_ascii() {
        let s =
            "a\u{1b}[31mred\u{1b}]0;title\u{7}\r\tb\u{202e}evil\u{2066}\u{200b}\u{feff}\u{0430}\\";
        let e = escape(s);
        assert!(e.is_ascii());
        assert!(!e.bytes().any(|b| b.is_ascii_control()));
        assert!(e.contains("\\u{1b}[31m"));
        assert!(e.contains("\\u{d}"));
        assert!(e.contains("\\u{9}"));
        assert!(e.contains("\\u{202e}"));
        assert!(e.contains("\\u{2066}"));
        assert!(e.contains("\\u{200b}"));
        assert!(e.contains("\\u{feff}"));
        assert!(e.contains("\\u{430}"));
        assert!(e.ends_with("\\\\"));
    }

    #[test]
    fn wraps_with_markers_and_numbers_lines() {
        let mut r = Renderer::new();
        r.block("recipe", &format!("{}\nshort\r", "x".repeat(250)));
        let (out, trunc) = r.finish();
        assert!(!trunc);
        assert!(out.contains("  +| "));
        assert!(out.lines().all(|l| l.len() <= WIDTH + 8));
        assert!(out.contains("    2| short\\u{d}"));
    }

    #[test]
    fn truncation_is_visible_and_reported() {
        let mut r = Renderer::new();
        let big = "y".repeat(90);
        for _ in 0..(CAP / 90 + 10) {
            r.line("", &big);
        }
        let (out, trunc) = r.finish();
        assert!(trunc);
        assert!(out.ends_with("cannot be approved here ...]\n"));
    }
}
