//! The canonical HTTP destination subset accepted for downstream targets.

use std::net::{Ipv4Addr, Ipv6Addr};

use rustls::pki_types::ServerName;

#[derive(Clone, Debug)]
pub struct Target {
    pub https: bool,
    /// Without IPv6 brackets.
    pub host: String,
    pub port: u16,
    /// Exactly as configured, for the `Host` header.
    pub authority: String,
    /// Path and optional query, sent verbatim.
    pub path: String,
    pub server_name: ServerName<'static>,
}

impl Target {
    pub fn parse(url: &str) -> Option<Self> {
        if !url.bytes().all(|b| (0x21..=0x7E).contains(&b)) {
            return None;
        }
        let (https, rest) = match url.strip_prefix("https://") {
            Some(rest) => (true, rest),
            None => (false, url.strip_prefix("http://")?),
        };
        let (authority, path) = rest.split_at(rest.find('/')?);
        let (host, port) = split_port(authority)?;
        let default_port = if https { 443 } else { 80 };
        let port = match port {
            None => default_port,
            Some(port) => {
                let number: u16 = port.parse().ok()?;
                if number.to_string() != port || number == 0 || number == default_port {
                    return None;
                }
                number
            }
        };
        let host = canonical_host(host)?;
        if !is_canonical_path(path) {
            return None;
        }
        // The HTTP types used on the wire must agree with this parse.
        let uri: http::Uri = url.parse().ok()?;
        if uri.authority()?.as_str() != authority || uri.path_and_query()?.as_str() != path {
            return None;
        }
        Some(Self {
            https,
            server_name: ServerName::try_from(host.clone()).ok()?,
            host,
            port,
            authority: authority.to_string(),
            path: path.to_string(),
        })
    }
}

fn split_port(authority: &str) -> Option<(&str, Option<&str>)> {
    let host_end = match authority.strip_prefix('[') {
        Some(_) => authority.find(']')? + 1,
        None => authority.find(':').unwrap_or(authority.len()),
    };
    let (host, rest) = authority.split_at(host_end);
    match rest {
        "" => Some((host, None)),
        _ => Some((host, Some(rest.strip_prefix(':')?))),
    }
}

fn canonical_host(host: &str) -> Option<String> {
    if let Some(literal) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        let address: Ipv6Addr = literal.parse().ok()?;
        return (address.to_string() == literal).then(|| literal.to_string());
    }
    let is_ipv4 = || {
        host.parse::<Ipv4Addr>()
            .is_ok_and(|address| address.to_string() == host)
    };
    (is_dns_name(host) || is_ipv4()).then(|| host.to_string())
}

fn is_dns_name(host: &str) -> bool {
    let is_label = |label: &str| {
        (1..=63).contains(&label.len())
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    let last = host.rsplit('.').next().unwrap_or_default();
    host.len() <= 253
        && host.split('.').all(is_label)
        && last.bytes().any(|b| b.is_ascii_lowercase())
        && !last.starts_with("0x")
}

fn is_canonical_path(path_and_query: &str) -> bool {
    let (path, query) = match path_and_query.split_once('?') {
        Some((path, query)) => (path, query),
        None => (path_and_query, ""),
    };
    let is_dot_segment = |segment: &str| {
        let decoded = segment.to_ascii_lowercase().replace("%2e", ".");
        decoded == "." || decoded == ".."
    };
    is_escaped(path, b"/") && is_escaped(query, b"/?") && !path.split('/').any(is_dot_segment)
}

/// Only RFC 3986 `pchar`, valid percent-encoding and `extra` bytes.
fn is_escaped(s: &str, extra: &[u8]) -> bool {
    let bytes = s.as_bytes();
    let is_hex = |i: usize| bytes.get(i).is_some_and(u8::is_ascii_hexdigit);
    bytes.iter().enumerate().all(|(i, b)| match b {
        b'%' => is_hex(i + 1) && is_hex(i + 2),
        _ => b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@".contains(b) || extra.contains(b),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_canonical_urls() {
        for (url, host, port, path) in [
            (
                "https://api.lan.internal/hooks/v1",
                "api.lan.internal",
                443,
                "/hooks/v1",
            ),
            (
                "https://192.168.1.10:8443/ingest?env=prod",
                "192.168.1.10",
                8443,
                "/ingest?env=prod",
            ),
            (
                "https://[2001:db8::1]/events",
                "2001:db8::1",
                443,
                "/events",
            ),
            ("https://[2001:db8::1]:8443/", "2001:db8::1", 8443, "/"),
            ("http://a1/%2F?x=/?", "a1", 80, "/%2F?x=/?"),
        ] {
            let target = Target::parse(url).unwrap_or_else(|| panic!("{url}"));
            assert_eq!((target.host.as_str(), target.port), (host, port));
            assert_eq!(target.path, path);
        }
    }

    #[test]
    fn rejects_everything_else() {
        for url in [
            "https://api.lan.internal",
            "https://api.lan.internal?x",
            "https://api.lan.internal:443/hooks",
            "http://api.lan.internal:80/hooks",
            "https://api.lan.internal:0/hooks",
            "https://api.lan.internal:08443/hooks",
            "https://api.lan.internal:/hooks",
            "https://api.lan.internal:65536/hooks",
            "HTTPS://api.lan.internal/hooks",
            "ftp://api.lan.internal/hooks",
            "https://API.LAN/hooks",
            "https://api.lan./hooks",
            "https://api..lan/hooks",
            "https://-api.lan/hooks",
            "https:///hooks",
            "https://127.1/hooks",
            "https://192.168.01.10/hooks",
            "https://2130706433/hooks",
            "https://0x7f000001/hooks",
            "https://a.0x7f/hooks",
            "https://[2001:0db8::1]/events",
            "https://[2001:DB8::1]/events",
            "https://[::1/events",
            "https://[::1]x/events",
            "https://api.lan.internal/a/../b",
            "https://api.lan.internal/./b",
            "https://api.lan.internal/%2e%2e/b",
            "https://api.lan.internal/%2E",
            "https://api.lan.internal/.%2e/b",
            "https://user@api.lan.internal/hooks",
            "https://api.lan.internal\\@evil/hooks",
            "https://api.lan.internal/hooks#frag",
            "https://api.lan.internal/a b",
            "https://api.lan.internal/%zz",
            "https://api.lan.internal/%2",
            "https://api.lan.internal/caf\u{e9}",
            "https://api.lan.internal/a\"b",
        ] {
            assert!(Target::parse(url).is_none(), "{url}");
        }
    }
}
