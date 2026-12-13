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

/// Parse a host, user@host, or the literal `ssh [-p PORT] [USER@]HOST` form.
/// This performs no lookup, expansion, persistence, or network access.
pub fn parse_quick_connect(text: &str) -> Result<QuickConnectTarget, QuickConnectError> {
    use QuickConnectError as Error;

    if text.len() > 1024 || text.chars().any(char::is_control) {
        return Err(Error::InvalidText);
    }
    let mut words = text.split_ascii_whitespace();
    let first = words.next().ok_or(Error::InvalidAddress)?;
    let (target, port) = if first == "ssh" {
        match words.next() {
            Some("-p") => {
                let port = words.next().ok_or(Error::InvalidPort)?;
                let port = port
                    .parse::<u16>()
                    .ok()
                    .filter(|number| *number != 0 && port.bytes().all(|byte| byte.is_ascii_digit()))
                    .ok_or(Error::InvalidPort)?;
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

    let (username, address) = match target.split_once('@') {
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
        None => (None, target),
    };
    let address = if let Some(unbracketed) =
        address.strip_prefix('[').and_then(|value| value.strip_suffix(']'))
    {
        unbracketed.parse::<Ipv6Addr>().map_err(|_| Error::InvalidAddress)?;
        unbracketed
    } else {
        if address.parse::<IpAddr>().is_err() && !valid_dns_name(address) {
            return Err(Error::InvalidAddress);
        }
        address
    };
    Ok(QuickConnectTarget { address: address.into(), username, port })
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
