// SPDX-License-Identifier: Apache-2.0

use std::net::{IpAddr, Ipv6Addr};

use serde::Serialize;
use specta::Type;

/// Literal fields that can populate the existing Add Host form.
#[derive(Debug, PartialEq, Eq, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct QuickConnectTarget {
    /// DNS name or IP literal.
    pub address: String,
    /// Remote user, if supplied.
    pub username: Option<String>,
    /// An explicitly supplied SSH port.
    pub port: Option<u16>,
}

/// Why the quick connection entry could not be parsed.
#[allow(missing_docs)]
#[derive(Debug, PartialEq, Eq, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub enum QuickConnectError {
    InvalidAddress,
    InvalidUsername,
    InvalidPort,
    UnsupportedOption,
    ExtraArguments,
    InvalidText,
}

/// Parse a literal SSH endpoint, an authority-only SSH URI or `ssh [-p PORT] [USER@]HOST`.
/// This performs no lookup, expansion, persistence, or network access.
pub fn parse_quick_connect(text: &str) -> Result<QuickConnectTarget, QuickConnectError> {
    use QuickConnectError as Error;

    if text.len() > 1024 || text.chars().any(char::is_control) {
        return Err(Error::InvalidText);
    }
    let mut words = text.split_ascii_whitespace();
    let first = words.next().ok_or(Error::InvalidAddress)?;
    let (target, option_port) = if first == "ssh" {
        match words.next() {
            Some("-p") => {
                let port = words.next().ok_or(Error::InvalidPort)?;
                let port = parse_port(port)?;
                (words.next().ok_or(Error::InvalidAddress)?, Some(port))
            }
            Some(target) => (target, None),
            None => return Err(Error::InvalidAddress),
        }
    } else {
        (first, None)
    };
    if target.starts_with('-') {
        return Err(Error::UnsupportedOption);
    }
    if let Some(extra) = words.next() {
        return Err(if extra.starts_with('-') {
            Error::UnsupportedOption
        } else {
            Error::ExtraArguments
        });
    }

    // Do not decode or normalize URI input into a different destination. In particular,
    // credentials, escaped delimiters, paths and remote commands have no representation here.
    let (authority, uri) = match target.split_once("://") {
        Some((scheme, value)) if scheme.eq_ignore_ascii_case("ssh") => (value, true),
        Some(_) => return Err(Error::InvalidAddress),
        None => (target, false),
    };
    let (username, endpoint) = match authority.split_once('@') {
        Some((username, address)) => {
            if username.is_empty()
                || username.len() > 255
                || username.starts_with('-')
                || !username
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
            {
                return Err(Error::InvalidUsername);
            }
            (Some(username.to_owned()), address)
        }
        None => (None, authority),
    };
    let (address, suffix) = if let Some(bracketed) = endpoint.strip_prefix('[') {
        let (host, rest) = bracketed.split_once(']').ok_or(Error::InvalidAddress)?;
        host.parse::<Ipv6Addr>().map_err(|_| Error::InvalidAddress)?;
        let suffix = if rest.is_empty() {
            None
        } else {
            Some(rest.strip_prefix(':').ok_or(Error::InvalidAddress)?)
        };
        (host, suffix)
    } else if !uri && endpoint.parse::<Ipv6Addr>().is_ok() {
        // A final numeric group is still part of the IPv6 address. Ports require brackets.
        (endpoint, None)
    } else {
        let (host, suffix) = match endpoint.split_once(':') {
            Some((_, port)) if port.contains(':') => return Err(Error::InvalidAddress),
            Some((host, port)) => (host, Some(port)),
            None => (endpoint, None),
        };
        if host.parse::<IpAddr>().is_err() && !valid_dns_name(host) {
            return Err(Error::InvalidAddress);
        }
        (host, suffix)
    };
    let port = match (option_port, suffix) {
        (Some(_), Some(_)) => return Err(Error::InvalidPort),
        (None, Some(port)) => Some(parse_port(port)?),
        (port, None) => port,
    };
    Ok(QuickConnectTarget { address: address.into(), username, port })
}

fn parse_port(text: &str) -> Result<u16, QuickConnectError> {
    text.parse::<u16>()
        .ok()
        .filter(|number| *number != 0 && text.bytes().all(|byte| byte.is_ascii_digit()))
        .ok_or(QuickConnectError::InvalidPort)
}

fn valid_dns_name(address: &str) -> bool {
    let name = address.strip_suffix('.').unwrap_or(address);
    !name.is_empty()
        && name.len() <= 253
        && !name.bytes().all(|byte| byte == b'.' || byte.is_ascii_digit())
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.bytes().all(|byte| byte == b'-' || byte.is_ascii_alphanumeric())
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_only_literal_connection_fields() {
        for (text, address, username, port) in [
            ("192.0.2.12", "192.0.2.12", None, None),
            ("ops@server.example", "server.example", Some("ops"), None),
            (" ssh   ops@server.example ", "server.example", Some("ops"), None),
            ("ssh -p 2222 ops@server.example", "server.example", Some("ops"), Some(2222)),
            ("ssh -p 65535 ops@[2001:db8::12]", "2001:db8::12", Some("ops"), Some(65535)),
            ("server.example:2222", "server.example", None, Some(2222)),
            ("ops@192.0.2.12:22", "192.0.2.12", Some("ops"), Some(22)),
            ("[2001:db8::12]:1", "2001:db8::12", None, Some(1)),
            ("ops@[::1]:2222", "::1", Some("ops"), Some(2222)),
            ("2001:db8::22", "2001:db8::22", None, None),
            ("ssh://server.example", "server.example", None, None),
            ("SSH://ops@server.example:2222", "server.example", Some("ops"), Some(2222)),
            ("ssh://[::1]", "::1", None, None),
            ("ssh://ops@[2001:db8::1]:65535", "2001:db8::1", Some("ops"), Some(65535)),
        ] {
            assert_eq!(
                parse_quick_connect(text),
                Ok(QuickConnectTarget {
                    address: address.into(),
                    username: username.map(str::to_owned),
                    port
                })
            );
        }
    }

    #[test]
    fn rejects_ambiguous_authorities_and_uri_components() {
        for text in [
            "ssh://",
            "ssh:///host",
            "https://host",
            "ssh://user:pass@host",
            "user:pass@host:22",
            "ssh://user%3Apass@host",
            "ssh://a@b@host",
            "ssh://@host",
            "ssh://host/",
            "ssh://host/run",
            "ssh://host?command=id",
            "ssh://host#anchor",
            "ssh://host:22/path",
            "ssh://host%2Fpath",
            "ssh://host\u{202e}example",
            "ssh://host\r\nother",
            "ssh://host id",
            "ssh://2001:db8::1",
            "ssh://[192.0.2.1]:22",
            "ssh://[::1]extra",
            "ssh://[::1]:",
            "ssh://[::1]:22:23",
            "ssh://host:+22",
            "ssh://host:0",
            "ssh://host:65536",
            "host:",
            "host:22:23",
            "[::1]:-22",
            "ops@host:65536",
            "ssh -p 22 host:22",
            "ssh -p 22 ssh://ops@host:2222",
        ] {
            assert!(parse_quick_connect(text).is_err(), "{text:?}");
        }
    }

    #[test]
    fn refuses_to_drop_arguments_or_misinterpret_addresses() {
        use QuickConnectError as Error;
        for (text, error) in [
            ("ssh -o ProxyCommand=x ops@server.example", Error::UnsupportedOption),
            ("ssh -J jump ops@server.example", Error::UnsupportedOption),
            ("ssh ops@server.example -J jump", Error::UnsupportedOption),
            ("ssh ops@server.example uptime", Error::ExtraArguments),
            ("ssh -p 65536 ops@server.example", Error::InvalidPort),
            ("ssh -p 0 ops@server.example", Error::InvalidPort),
            ("ops@server.example\n", Error::InvalidText),
            ("ssh\tops@server.example", Error::InvalidText),
            ("ssh @server.example", Error::InvalidUsername),
            ("ops@192.0.2.256", Error::InvalidAddress),
            ("ops@server.example;uptime", Error::InvalidAddress),
            ("ops@[server.example]", Error::InvalidAddress),
            ("ops@", Error::InvalidAddress),
        ] {
            assert_eq!(parse_quick_connect(text), Err(error), "{text}");
        }
    }
}
