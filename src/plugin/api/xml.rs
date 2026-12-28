//! A small reader for the XML answers of an API. It knows elements, text, the
//! five named entities and one `xmlns` attribute. Everything else (DTD, other
//! entities, comments, CDATA, processing instructions, prefixes) is refused:
//! an answer that is not understood completely says nothing.

const MAX_BYTES: usize = 64 * 1024;
const MAX_DEPTH: usize = 16;
const MAX_ELEMENTS: usize = 2048;

#[derive(Debug)]
pub(crate) struct Element {
    pub name: String,
    text: String,
    children: Vec<Element>,
}

#[cfg(feature = "api-emulator-write")]
impl Element {
    /// Whether an element of this name is directly in it.
    pub fn has(&self, name: &str) -> bool {
        self.children.iter().any(|c| c.name == name)
    }
}

/// The answer as a tree. The texts of the errors are Sinter's own.
pub(crate) fn parse(body: &[u8]) -> Result<Element, String> {
    if body.len() > MAX_BYTES {
        return Err("the answer is larger than an XML answer may be".into());
    }
    let text = std::str::from_utf8(body)
        .ok()
        .filter(|t| t.chars().all(|c| !c.is_control() || "\t\r\n".contains(c)))
        .ok_or_else(broken)?;
    let mut r = Reader {
        rest: text,
        elements: 0,
    };
    if let Some(t) = r.rest.strip_prefix("<?xml ") {
        let (head, rest) = t.split_once("?>").ok_or_else(broken)?;
        let head = head.replace('\'', "\"").to_ascii_lowercase();
        if !matches!(
            head.trim_end(),
            "version=\"1.0\"" | "version=\"1.0\" encoding=\"utf-8\""
        ) {
            return Err(broken());
        }
        r.rest = rest;
    }
    r.space();
    let root = r.element(1)?;
    r.space();
    if r.rest.is_empty() {
        Ok(root)
    } else {
        Err(broken())
    }
}

fn broken() -> String {
    "the answer is not the simple XML that Sinter reads".into()
}

struct Reader<'a> {
    rest: &'a str,
    elements: usize,
}

impl<'a> Reader<'a> {
    fn space(&mut self) {
        self.rest = self.rest.trim_start_matches([' ', '\t', '\r', '\n']);
    }

    fn take(&mut self, s: &str) -> bool {
        match self.rest.strip_prefix(s) {
            Some(r) => {
                self.rest = r;
                true
            }
            None => false,
        }
    }

    fn need(&mut self, s: &str) -> Result<(), String> {
        self.take(s).then_some(()).ok_or_else(broken)
    }

    fn name(&mut self) -> Result<&'a str, String> {
        let end = self
            .rest
            .find(|c: char| !(c.is_ascii_alphanumeric() || "_-.".contains(c)))
            .ok_or_else(broken)?;
        let (name, rest) = self.rest.split_at(end);
        if !name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') {
            return Err(broken());
        }
        self.rest = rest;
        Ok(name)
    }

    fn element(&mut self, depth: usize) -> Result<Element, String> {
        self.elements += 1;
        if depth > MAX_DEPTH || self.elements > MAX_ELEMENTS {
            return Err("the answer is nested too deeply or has too many elements".into());
        }
        self.need("<")?;
        let mut e = Element {
            name: self.name()?.to_string(),
            text: String::new(),
            children: Vec::new(),
        };
        if self.take(" xmlns=\"") {
            let (value, rest) = self.rest.split_once('"').ok_or_else(broken)?;
            if value.contains(['<', '&']) {
                return Err(broken());
            }
            self.rest = rest;
        }
        self.space();
        if self.take("/>") {
            return Ok(e);
        }
        self.need(">")?;
        loop {
            let end = self.rest.find('<').ok_or_else(broken)?;
            let (text, rest) = self.rest.split_at(end);
            self.rest = rest;
            unescape(text, &mut e.text)?;
            if self.take("</") {
                if self.name()? != e.name {
                    return Err(broken());
                }
                self.space();
                self.need(">")?;
                break;
            }
            e.children.push(self.element(depth + 1)?);
        }
        if !e.children.is_empty() {
            // Text beside elements has no meaning here.
            if !e.text.trim().is_empty() {
                return Err(broken());
            }
            e.text.clear();
        }
        Ok(e)
    }
}

fn unescape(text: &str, out: &mut String) -> Result<(), String> {
    let mut parts = text.split('&');
    out.push_str(parts.next().unwrap_or_default());
    for p in parts {
        let (name, rest) = p.split_once(';').ok_or_else(broken)?;
        out.push(match name {
            "amp" => '&',
            "lt" => '<',
            "gt" => '>',
            "quot" => '"',
            "apos" => '\'',
            _ => return Err(broken()),
        });
        out.push_str(rest);
    }
    Ok(())
}

impl Element {
    /// The text at `Root/Child/…`. `None` only when the last element alone is
    /// missing; a missing parent, a repeated element or one with elements
    /// inside is an error.
    pub fn text_at(&self, path: &str) -> Result<Option<&str>, String> {
        let not_there =
            || "the answer does not have the elements that the catalog names".to_string();
        let mut steps = path.split('/').peekable();
        if steps.next() != Some(self.name.as_str()) {
            return Err(not_there());
        }
        let mut at = self;
        while let Some(s) = steps.next() {
            let mut found = at.children.iter().filter(|c| c.name == s);
            at = match (found.next(), found.next()) {
                (Some(one), None) => one,
                (None, _) if steps.peek().is_none() => return Ok(None),
                (None, _) => return Err(not_there()),
                _ => return Err("the answer has an element twice".into()),
            };
        }
        if at.children.is_empty() {
            Ok(Some(&at.text))
        } else {
            Err(not_there())
        }
    }
}
