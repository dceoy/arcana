//! Header, media type and deny-list rules enforced identically at the edge and on the LAN.

pub const MAX_CONTENT_TYPE_BYTES: usize = 1_024;
pub const MAX_FORWARDED_HEADERS: usize = 64;
pub const MAX_FORWARDED_HEADER_BYTES: usize = 8_192;

const HOP_BY_HOP: [&str; 10] = [
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "expect",
];

const RESERVED: [&str; 8] = [
    "host",
    "set-cookie",
    "forwarded",
    "true-client-ip",
    "x-arcana-delivery-id",
    "x-http-method-override",
    "x-method-override",
    "x-http-method",
];

/// Names that may never be taken from a caller. `name` must already be lowercase.
pub fn is_forwarding_denied(name: &str) -> bool {
    is_reserved(name)
        || matches!(
            name,
            "authorization" | "cookie" | "content-length" | "content-type" | "content-encoding"
        )
}

/// Names that may never be injected from the LAN configuration. `name` must already be lowercase.
pub fn is_injection_denied(name: &str) -> bool {
    is_reserved(name) || name.starts_with("content-")
}

fn is_reserved(name: &str) -> bool {
    HOP_BY_HOP.contains(&name)
        || RESERVED.contains(&name)
        || name.starts_with("x-forwarded-")
        || name.starts_with("cf-")
}

fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

fn is_token(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(is_tchar)
}

/// RFC 9110 field name of `1..=128` bytes.
pub fn is_name(s: &str) -> bool {
    s.len() <= 128 && is_token(s)
}

pub fn is_lowercase_name(s: &str) -> bool {
    is_name(s) && !s.bytes().any(|b| b.is_ascii_uppercase())
}

/// Printable US-ASCII plus HTAB.
pub fn is_value(s: &str) -> bool {
    s.bytes().all(|b| b == b'\t' || (0x20..=0x7E).contains(&b))
}

/// `1..=128` visible ASCII excluding `,`, so comma-combined duplicates never qualify.
pub fn is_idempotency_key(s: &str) -> bool {
    crate::auth::is_visible(s, 1, 128) && !s.contains(',')
}

pub fn is_route_id(s: &str) -> bool {
    let mut bytes = s.bytes();
    s.len() <= 64
        && bytes
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// Lowercased names nominated by a `Connection` header value.
pub fn connection_nominations(value: Option<&str>) -> Vec<String> {
    value
        .unwrap_or_default()
        .split(',')
        .map(|name| name.trim_matches([' ', '\t']).to_ascii_lowercase())
        .filter(|name| !name.is_empty())
        .collect()
}

/// Returns the lowercased `type/subtype` of a syntactically valid RFC 9110 media type.
pub fn media_type(value: &str) -> Option<String> {
    if !is_value(value) {
        return None;
    }
    let (essence, mut rest) = value.split_at(value.find([';', ' ', '\t']).unwrap_or(value.len()));
    let (kind, subtype) = essence.split_once('/')?;
    if !is_token(kind) || !is_token(subtype) {
        return None;
    }
    // parameters = *( OWS ";" OWS [ token "=" ( token / quoted-string ) ] )
    loop {
        let after_ows = rest.trim_start_matches([' ', '\t']);
        if after_ows.is_empty() {
            // Trailing whitespace is not part of the field value grammar.
            return rest.is_empty().then(|| essence.to_ascii_lowercase());
        }
        let parameter = after_ows
            .strip_prefix(';')?
            .trim_start_matches([' ', '\t']);
        rest = if parameter.is_empty() || parameter.starts_with(';') {
            parameter
        } else {
            let (name, value) = parameter.split_once('=')?;
            if !is_token(name) {
                return None;
            }
            parameter_value_end(value)?
        };
    }
}

fn parameter_value_end(value: &str) -> Option<&str> {
    let Some(quoted) = value.strip_prefix('"') else {
        let end = value.bytes().take_while(|b| is_tchar(*b)).count();
        return (end > 0).then(|| &value[end..]);
    };
    let mut escaped = false;
    for (i, b) in quoted.bytes().enumerate() {
        match b {
            _ if escaped => escaped = false,
            b'\\' => escaped = true,
            b'"' => return Some(&quoted[i + 1..]),
            _ => {}
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn media_type_syntax() {
        for (value, essence) in [
            ("application/json", Some("application/json")),
            ("Application/JSON; charset=utf-8", Some("application/json")),
            ("text/plain;", Some("text/plain")),
            ("text/plain ; ; a=b", Some("text/plain")),
            (r#"text/plain; a="x,\"y;z""#, Some("text/plain")),
            ("", None),
            ("json", None),
            ("a/b/c", None),
            ("a/", None),
            ("a/b, c/d", None),
            ("a/b; q", None),
            ("a/b; q=", None),
            ("a/b; q = 1", None),
            (r#"a/b; q="x"#, None),
            (r#"a/b; q="x"y"#, None),
            ("a/b ", None),
            ("a/b; q=é", None),
        ] {
            assert_eq!(media_type(value).as_deref(), essence, "{value}");
        }
    }

    #[test]
    fn deny_lists() {
        for (name, forwarding, injection) in [
            ("x-event-type", false, false),
            ("authorization", true, false),
            ("cookie", true, false),
            ("proxy-authorization", true, true),
            ("content-type", true, true),
            ("content-language", false, true),
            ("x-forwarded-for", true, true),
            ("cf-ray", true, true),
            ("x-arcana-delivery-id", true, true),
            ("x-http-method-override", true, true),
            ("set-cookie", true, true),
        ] {
            assert_eq!(is_forwarding_denied(name), forwarding, "{name}");
            assert_eq!(is_injection_denied(name), injection, "{name}");
        }
    }

    #[test]
    fn grammars() {
        for (id, ok) in [
            ("a", true),
            ("0_-b", true),
            ("", false),
            ("-a", false),
            ("A", false),
            ("a".repeat(65).as_str(), false),
        ] {
            assert_eq!(is_route_id(id), ok, "{id}");
        }
        for (key, ok) in [("evt_1", true), ("", false), ("a,b", false), ("a b", false)] {
            assert_eq!(is_idempotency_key(key), ok, "{key}");
        }
        assert!(is_lowercase_name("x-a") && !is_lowercase_name("X-A") && !is_name("x a"));
        assert!(!is_name(&"a".repeat(129)));
        assert_eq!(
            connection_nominations(Some("close,\t X-Event-Type ,")),
            ["close", "x-event-type"]
        );
    }
}
