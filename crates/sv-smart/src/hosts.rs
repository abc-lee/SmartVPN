//! Text-level management of the SmartVPN section inside the Windows hosts file.
//!
//! Everything here is pure: no files, no Windows APIs, no clock. The writer in
//! `sv-net` reads the bytes, calls these functions, and puts them back.
//!
//! The section is delimited by two marker lines and contains one record per
//! line, `address<TAB>name`. IPv6 addresses are written without brackets, the
//! documented Windows form.

use std::fmt::Write as _;
use std::net::IpAddr;

pub const START_MARKER: &str = "# >>> SmartVPN smart-routing (managed) >>>";
pub const END_MARKER: &str = "# <<< SmartVPN smart-routing <<<";

/// One address with one or more names. Expand to records when sorting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub ip: IpAddr,
    pub names: Vec<String>,
}

/// A bare hostname: at least two labels, no wildcard, no port, no scheme.
///
/// The writer calls this as its last line of defence, so it must reject
/// everything that could corrupt a hosts line: whitespace, control characters,
/// `#` (comment), `:` (port/IPv6), `/` (path), and overlong labels.
pub fn validate_names(names: &[String]) -> Result<(), String> {
    for name in names {
        validate_name(name)?;
    }
    Ok(())
}

fn validate_name(name: &str) -> Result<(), String> {
    let reject = |why: &str| Err(format!("{name:?} {why}"));
    if name.is_empty() {
        return reject("is empty");
    }
    if !name.is_ascii() {
        return reject("is not ASCII");
    }
    if name.len() > 253 {
        return reject("is longer than 253 bytes");
    }
    if name.starts_with('.') || name.ends_with('.') {
        return reject("must not start or end with '.'");
    }
    if name.contains('*') {
        return reject("must not contain '*'");
    }
    for bad in ['#', ':', '/', '\\'] {
        if name.contains(bad) {
            return Err(format!("{name:?} must not contain {bad:?}"));
        }
    }
    if name.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return reject("must not contain whitespace or control characters");
    }
    let labels: Vec<&str> = name.split('.').collect();
    if labels.len() < 2 {
        return reject("needs at least two labels");
    }
    for label in labels {
        if label.is_empty() {
            return reject("has an empty label");
        }
        if label.len() > 63 {
            return reject("has a label longer than 63 bytes");
        }
        if label.starts_with('-') || label.ends_with('-') {
            return reject("has a label starting or ending with '-'");
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return reject("contains a character outside [A-Za-z0-9_-]");
        }
    }
    Ok(())
}

/// The managed section for `entries`, using LF line endings.
///
/// Records are sorted by name then address so identical input always produces
/// identical bytes. An empty entry list produces an empty string (no markers).
pub fn block(entries: &[Entry]) -> String {
    let mut records: Vec<(String, IpAddr)> = entries
        .iter()
        .flat_map(|entry| {
            entry
                .names
                .iter()
                .map(move |name| (name.trim().trim_end_matches('.').to_ascii_lowercase(), entry.ip))
        })
        .filter(|(name, _)| !name.is_empty())
        .collect();
    records.sort();
    records.dedup();
    if records.is_empty() {
        return String::new();
    }
    let mut out = String::new();
    out.push_str(START_MARKER);
    out.push('\n');
    for (name, ip) in records {
        let _ = writeln!(out, "{ip}\t{name}");
    }
    out.push_str(END_MARKER);
    out.push('\n');
    out
}

/// Replace (or append) the managed section in `existing`.
///
/// The user's bytes are preserved: only our marker lines and the single blank
/// separator line disappear. The new section uses the file's own line endings
/// (CRLF unless the file is LF-only). Merging twice with the same block is
/// idempotent.
pub fn merge(existing: &str, block: &str) -> String {
    let eol = if existing.contains("\r\n") { "\r\n" } else { "\n" };
    let user = strip_managed(existing);
    if block.trim().is_empty() {
        return user;
    }
    let block = block.replace('\n', eol);
    if user.is_empty() {
        return block;
    }
    let mut out = user;
    if !out.ends_with(eol) {
        out.push_str(eol);
    }
    // Exactly one blank line between the user's text and our section.
    out.push_str(eol);
    out.push_str(&block);
    out
}

/// Remove the managed section, restoring the user's bytes as closely as the
/// on-disk text allows (trailing blank lines at EOF are canonicalised).
pub fn clear(existing: &str) -> String {
    strip_managed(existing)
}

/// Names that already have a record outside our section.
///
/// Comparison is an exact, case-insensitive token match after the comment part
/// of each line is dropped. There is deliberately no suffix matching: a user
/// entry for `app.example.com` does not conflict with `api.app.example.com`.
pub fn conflicts(existing: &str, names: &[String]) -> Vec<String> {
    let managed = managed_range(existing);
    let mut found: Vec<String> = Vec::new();
    for (index, line) in existing.lines().enumerate() {
        let offset = line_offset(existing, index);
        if let Some((start, end)) = managed {
            if offset >= start && offset < end {
                continue;
            }
        }
        let content = match line.find('#') {
            Some(pos) => &line[..pos],
            None => line,
        };
        let tokens: Vec<&str> = content.split_whitespace().collect();
        // The first token is the address; the rest are names.
        for token in tokens.iter().skip(1) {
            if let Some(name) = names
                .iter()
                .find(|name| name.eq_ignore_ascii_case(token))
            {
                if !found.iter().any(|seen| seen.eq_ignore_ascii_case(name)) {
                    found.push(name.clone());
                }
            }
        }
    }
    found
}

fn strip_managed(existing: &str) -> String {
    let Some((start, end)) = managed_range(existing) else {
        return existing.to_string();
    };
    let mut out = String::with_capacity(existing.len());
    out.push_str(&existing[..start]);
    out.push_str(&existing[end..]);
    // Drop the blank separator line we inserted before the section, if any.
    let eol = if out.contains("\r\n") { "\r\n" } else { "\n" };
    while out.ends_with(&format!("{eol}{eol}")) {
        let cut = out.len() - eol.len();
        out.truncate(cut);
        break;
    }
    out
}

/// Byte range of the managed section including its trailing newline.
/// A start marker without an end marker runs to EOF (interrupted write).
fn managed_range(text: &str) -> Option<(usize, usize)> {
    let start = text.find(START_MARKER)?;
    let start = line_start(text, start);
    let after_start = start + START_MARKER.len();
    let end = match text[after_start..].find(END_MARKER) {
        Some(pos) => {
            let marker = after_start + pos;
            let line_end = text[marker..]
                .find('\n')
                .map(|pos| marker + pos + 1)
                .unwrap_or(text.len());
            line_end
        }
        None => text.len(),
    };
    Some((start, end))
}

fn line_start(text: &str, position: usize) -> usize {
    text[..position].rfind('\n').map(|pos| pos + 1).unwrap_or(0)
}

fn line_offset(text: &str, index: usize) -> usize {
    let mut offset = 0;
    for (current, line) in text.split_inclusive('\n').enumerate() {
        if current == index {
            return offset;
        }
        offset += line.len();
    }
    offset
}
