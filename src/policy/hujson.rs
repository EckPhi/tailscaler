//! Minimal HuJSON parser that keeps byte spans, so edits are targeted text
//! splices: comments, formatting and unknown fields elsewhere in the file
//! are preserved verbatim (no plain JSON round-trip).

use anyhow::{anyhow, bail, Result};

#[derive(Debug, Clone)]
pub enum HNode {
    Object {
        start: usize,
        end: usize,
        entries: Vec<HEntry>,
    },
    Array {
        start: usize,
        end: usize,
        items: Vec<HNode>,
    },
    Scalar {
        start: usize,
        end: usize,
        raw: String,
    },
}

#[derive(Debug, Clone)]
pub struct HEntry {
    pub key: String,
    pub value: HNode,
}

impl HNode {
    pub fn span(&self) -> (usize, usize) {
        match self {
            HNode::Object { start, end, .. } => (*start, *end),
            HNode::Array { start, end, .. } => (*start, *end),
            HNode::Scalar { start, end, .. } => (*start, *end),
        }
    }

    /// Semantic value (comments dropped). HuJSON single-quoted strings are
    /// converted; everything else is JSON-compatible.
    pub fn value(&self) -> Result<serde_json::Value> {
        match self {
            HNode::Object { entries, .. } => {
                let mut map = serde_json::Map::new();
                for e in entries {
                    map.insert(e.key.clone(), e.value.value()?);
                }
                Ok(serde_json::Value::Object(map))
            }
            HNode::Array { items, .. } => {
                let mut v = Vec::with_capacity(items.len());
                for i in items {
                    v.push(i.value()?);
                }
                Ok(serde_json::Value::Array(v))
            }
            HNode::Scalar { raw, .. } => scalar_value(raw),
        }
    }
}

fn scalar_value(raw: &str) -> Result<serde_json::Value> {
    let t = raw.trim();
    if t.starts_with('"') || t.starts_with('\'') {
        Ok(serde_json::Value::String(unescape(t)?))
    } else {
        serde_json::from_str(t).map_err(|e| anyhow!("bad scalar {t:?}: {e}"))
    }
}

/// Unescape a HuJSON string literal (single or double quoted) to its content.
fn unescape(lit: &str) -> Result<String> {
    let inner = &lit[1..lit.len().saturating_sub(1)];
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                Some('r') => out.push('\r'),
                Some('b') => out.push('\u{0008}'),
                Some('f') => out.push('\u{000C}'),
                Some('/') => out.push('/'),
                Some('\\') => out.push('\\'),
                Some('\'') => out.push('\''),
                Some('"') => out.push('"'),
                Some('u') => {
                    let hex: String = chars.by_ref().take(4).collect();
                    let cp = u32::from_str_radix(&hex, 16)
                        .map_err(|_| anyhow!("bad \\u escape in {lit:?}"))?;
                    out.push(char::from_u32(cp).ok_or_else(|| anyhow!("bad codepoint"))?);
                }
                Some(other) => return Err(anyhow!("unsupported escape \\{other}")),
                None => bail!("trailing backslash in {lit:?}"),
            }
        } else {
            out.push(c);
        }
    }
    Ok(out)
}

struct Parser<'a> {
    text: &'a str,
    pos: usize,
}

/// Parse a HuJSON document into a span-annotated tree.
pub fn parse(text: &str) -> Result<HNode> {
    let mut p = Parser { text, pos: 0 };
    p.skip_trivia();
    let node = p.parse_value()?;
    p.skip_trivia();
    if p.pos != text.len() {
        bail!("trailing content at byte {}", p.pos);
    }
    Ok(node)
}

impl<'a> Parser<'a> {
    fn bytes(&self) -> &'a [u8] {
        self.text.as_bytes()
    }

    fn skip_trivia(&mut self) {
        loop {
            while self.pos < self.bytes().len() && (self.bytes()[self.pos] as char).is_whitespace() {
                self.pos += 1;
            }
            if self.bytes().get(self.pos) == Some(&b'/')
                && self.bytes().get(self.pos + 1) == Some(&b'/')
            {
                while self.pos < self.bytes().len() && self.bytes()[self.pos] != b'\n' {
                    self.pos += 1;
                }
            } else if self.bytes().get(self.pos) == Some(&b'/')
                && self.bytes().get(self.pos + 1) == Some(&b'*')
            {
                self.pos += 2;
                while self.pos + 1 < self.bytes().len()
                    && !(self.bytes()[self.pos] == b'*' && self.bytes()[self.pos + 1] == b'/')
                {
                    self.pos += 1;
                }
                self.pos = (self.pos + 2).min(self.bytes().len());
            } else {
                return;
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes().get(self.pos).copied()
    }

    fn expect(&mut self, b: u8) -> Result<()> {
        if self.peek() == Some(b) {
            self.pos += 1;
            Ok(())
        } else {
            bail!("expected {:?} at byte {}", b as char, self.pos)
        }
    }

    fn parse_value(&mut self) -> Result<HNode> {
        self.skip_trivia();
        let start = self.pos;
        match self.peek() {
            Some(b'{') => self.parse_object(start),
            Some(b'[') => self.parse_array(start),
            Some(b'"') | Some(b'\'') => self.parse_string(start),
            Some(_) => self.parse_scalar(start),
            None => bail!("unexpected end of input"),
        }
    }

    fn parse_object(&mut self, start: usize) -> Result<HNode> {
        self.expect(b'{')?;
        let mut entries = Vec::new();
        loop {
            self.skip_trivia();
            if self.peek() == Some(b'}') {
                self.pos += 1;
                return Ok(HNode::Object {
                    start,
                    end: self.pos,
                    entries,
                });
            }
            let key = self.parse_string_content()?;
            self.skip_trivia();
            self.expect(b':')?;
            let value = self.parse_value()?;
            entries.push(HEntry { key, value });
            self.skip_trivia();
            if self.peek() == Some(b',') {
                self.pos += 1;
            }
        }
    }

    fn parse_array(&mut self, start: usize) -> Result<HNode> {
        self.expect(b'[')?;
        let mut items = Vec::new();
        loop {
            self.skip_trivia();
            if self.peek() == Some(b']') {
                self.pos += 1;
                return Ok(HNode::Array {
                    start,
                    end: self.pos,
                    items,
                });
            }
            items.push(self.parse_value()?);
            self.skip_trivia();
            if self.peek() == Some(b',') {
                self.pos += 1;
            }
        }
    }

    fn parse_string(&mut self, start: usize) -> Result<HNode> {
        let content = self.parse_string_content()?;
        let end = self.pos;
        // Store a canonical JSON-quoted literal so scalar_value() can unescape.
        let raw = serde_json::to_string(&content).unwrap_or_else(|_| format!("\"{content}\""));
        Ok(HNode::Scalar { start, end, raw })
    }

    /// Parse a quoted string, returning the *unescaped* content.
    fn parse_string_content(&mut self) -> Result<String> {
        let quote = self.peek().ok_or_else(|| anyhow!("expected string"))?;
        if quote != b'"' && quote != b'\'' {
            bail!("expected string at byte {}", self.pos);
        }
        self.pos += 1;
        let mut out = String::new();
        while let Some(c) = self.peek() {
            if c == b'\\' {
                self.pos += 1;
                match self.peek() {
                    Some(b'n') => out.push('\n'),
                    Some(b't') => out.push('\t'),
                    Some(b'r') => out.push('\r'),
                    Some(b'b') => out.push('\u{0008}'),
                    Some(b'f') => out.push('\u{000C}'),
                    Some(b'/') => out.push('/'),
                    Some(b'\\') => out.push('\\'),
                    Some(b'\'') => out.push('\''),
                    Some(b'"') => out.push('"'),
                    Some(b'u') => {
                        self.pos += 1;
                        let mut hex = String::new();
                        for _ in 0..4 {
                            hex.push(self.bytes()[self.pos] as char);
                            self.pos += 1;
                        }
                        let cp = u32::from_str_radix(&hex, 16)
                            .map_err(|_| anyhow!("bad \\u escape"))?;
                        out.push(char::from_u32(cp).ok_or_else(|| anyhow!("bad codepoint"))?);
                        continue;
                    }
                    Some(other) => return Err(anyhow!("unsupported escape \\{}", other as char)),
                    None => bail!("trailing backslash in string"),
                }
                self.pos += 1;
                continue;
            }
            if c == quote {
                self.pos += 1;
                return Ok(out);
            }
            out.push(c as char);
            self.pos += 1;
        }
        bail!("unterminated string")
    }

    fn parse_scalar(&mut self, start: usize) -> Result<HNode> {
        while let Some(c) = self.peek() {
            match c {
                b',' | b'}' | b']' | b':' | b' ' | b'\t' | b'\n' | b'\r' | b'/' => break,
                _ => self.pos += 1,
            }
        }
        let raw = self.text[start..self.pos].trim().to_string();
        if raw.is_empty() {
            bail!("empty scalar at byte {start}");
        }
        Ok(HNode::Scalar {
            start,
            end: self.pos,
            raw,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathSeg {
    Key(String),
    Index(usize),
    /// Append to an array.
    Append,
}

/// Navigate to a node by path.
pub fn get<'a>(mut node: &'a HNode, path: &[PathSeg]) -> Option<&'a HNode> {
    for seg in path {
        node = match (node, seg) {
            (HNode::Object { entries, .. }, PathSeg::Key(k)) => {
                entries.iter().find(|e| &e.key == k).map(|e| &e.value)?
            }
            (HNode::Array { items, .. }, PathSeg::Index(i)) => items.get(*i)?,
            _ => return None,
        };
    }
    Some(node)
}

/// Apply a targeted edit: replace the node at `path` with `new_json`, or
/// append to the array at `path` when the last segment is `PathSeg::Append`.
/// Returns the new full document text; everything outside the edited span
/// (including all comments) is preserved byte-for-byte.
pub fn set(doc: &str, root: &HNode, path: &[PathSeg], new_json: &str) -> Result<String> {
    if path.is_empty() {
        return Ok(new_json.to_string());
    }
    let (last, parents) = path.split_last().unwrap();
    let parent = get(root, parents).ok_or_else(|| anyhow!("path not found: {path:?}"))?;
    match (parent, last) {
        (HNode::Object { entries, end, .. }, PathSeg::Key(k)) => {
            if let Some(e) = entries.iter().find(|e| &e.key == k) {
                let (s, e2) = e.value.span();
                Ok(splice(doc, s, e2, new_json))
            } else {
                let comma = if needs_comma(doc, end - 1) { "," } else { "" };
                let insert = format!("{comma}\n  \"{k}\": {new_json}");
                Ok(splice(doc, end - 1, end - 1, &insert))
            }
        }
        (HNode::Array { items, .. }, PathSeg::Index(i)) => {
            let item = items
                .get(*i)
                .ok_or_else(|| anyhow!("index {i} out of range"))?;
            let (s, e) = item.span();
            Ok(splice(doc, s, e, new_json))
        }
        (HNode::Array { end, .. }, PathSeg::Append) => {
            let comma = if needs_comma(doc, end - 1) { "," } else { "" };
            let insert = format!("{comma}\n  {new_json}");
            Ok(splice(doc, end - 1, end - 1, &insert))
        }
        _ => Err(anyhow!("cannot apply edit at path {path:?}")),
    }
}

/// True when the non-trivia character before `pos` is not an opening bracket
/// or comma — i.e. the container already has items and a trailing comma was
/// (or was not) written. Used to avoid emitting `, ,` on append.
fn needs_comma(doc: &str, pos: usize) -> bool {
    let before = doc[..pos].trim_end();
    !before.is_empty() && !before.ends_with('{') && !before.ends_with('[') && !before.ends_with(',')
}

fn splice(doc: &str, start: usize, end: usize, replacement: &str) -> String {
    let mut out = String::with_capacity(doc.len() + replacement.len());
    out.push_str(&doc[..start]);
    out.push_str(replacement);
    out.push_str(&doc[end..]);
    out
}

/// Simple line-based LCS diff rendered as +/- lines (unified-ish, no hunks).
pub fn diff_lines(old: &str, new: &str) -> Vec<String> {
    let a: Vec<&str> = old.lines().collect();
    let b: Vec<&str> = new.lines().collect();
    let n = a.len();
    let m = b.len();
    // LCS table
    let mut dp = vec![vec![0usize; m + 1]; n + 1];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            dp[i][j] = if a[i] == b[j] {
                dp[i + 1][j + 1] + 1
            } else {
                dp[i + 1][j].max(dp[i][j + 1])
            };
        }
    }
    let mut out = Vec::new();
    let (mut i, mut j) = (0, 0);
    while i < n && j < m {
        if a[i] == b[j] {
            out.push(format!("  {}", a[i]));
            i += 1;
            j += 1;
        } else if dp[i + 1][j] >= dp[i][j + 1] {
            out.push(format!("- {}", a[i]));
            i += 1;
        } else {
            out.push(format!("+ {}", b[j]));
            j += 1;
        }
    }
    while i < n {
        out.push(format!("- {}", a[i]));
        i += 1;
    }
    while j < m {
        out.push(format!("+ {}", b[j]));
        j += 1;
    }
    out
}
