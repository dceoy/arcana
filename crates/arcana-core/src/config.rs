//! Validation helpers shared by the edge and agent configuration files.
//!
//! Diagnostics name configuration field paths only, never the configured values.

use serde::de::DeserializeOwned;

/// Deserializes TOML. The parser's own message can quote source text, so only the line is reported.
pub fn from_toml<T: DeserializeOwned>(source: &str) -> Result<T, String> {
    toml::from_str(source).map_err(|e| match e.span() {
        Some(span) => {
            let line = source[..span.start].matches('\n').count() + 1;
            format!("invalid TOML or schema at line {line}")
        }
        None => "invalid TOML or schema".to_string(),
    })
}

/// Turns a failed check into an error naming `path`.
pub fn check(ok: bool, path: impl std::fmt::Display, rule: &str) -> Result<(), String> {
    if ok {
        Ok(())
    } else {
        Err(format!("{path}: {rule}"))
    }
}

/// `^[A-Z][A-Z0-9_]{0,127}$`
pub fn is_reference(name: &str) -> bool {
    name.len() <= 128
        && name.starts_with(|c: char| c.is_ascii_uppercase())
        && name
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

pub fn all_unique<'a>(names: impl IntoIterator<Item = &'a String>) -> bool {
    let mut seen = std::collections::BTreeSet::new();
    names.into_iter().all(|name| seen.insert(name))
}

/// Validates a `forward_headers` list.
pub fn check_forward_headers(names: &[String], path: &str) -> Result<(), String> {
    for (i, name) in names.iter().enumerate() {
        check_caller_header(name, &format!("{path}[{i}]"))?;
    }
    check(all_unique(names), path, "must not contain duplicates")
}

/// Validates a lowercase-source header name that is read from the caller.
pub fn check_caller_header(name: &str, path: &str) -> Result<(), String> {
    check(
        crate::headers::is_lowercase_name(name),
        path,
        "must be a lowercase RFC 9110 token of 1..=128 bytes",
    )?;
    check(
        !crate::headers::is_forwarding_denied(name),
        path,
        "names a denied header",
    )
}
