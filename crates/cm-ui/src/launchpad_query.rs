//! Pure SSH quick-connect query parser for the Launchpad search box.
//!
//! Compiled for both native and `wasm32` consumers so desktop and browser
//! shells share the exact same parsing, validation, and Quick Connect prefill
//! behavior.

use std::net::Ipv6Addr;

use cm_core::{Connection, ConnectionId};
use slint::SharedString;

use crate::RecentItem;
use crate::domain_ui_id::{connection_id_text, parse_connection_id};
use crate::tree::conn_host_kind;

/// Maximum Launchpad recents / search results displayed at once.
pub(crate) const MAX_LAUNCHPAD_RESULTS: usize = 10;
/// Maximum recent connections listed in the "+" button's context menu.
#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
pub(crate) const NEW_TAB_MAX_RECENTS: usize = 5;

/// Default SSH TCP port when omitted from a quick-connect query.
pub const DEFAULT_SSH_PORT: u16 = 22;
/// Upper bound on total Unicode scalar values accepted by [`parse_ssh_quick_query`].
pub const MAX_SSH_QUERY_CHARS: usize = 512;
/// RFC 1035 / DNS maximum hostname length.
pub const MAX_SSH_HOST_CHARS: usize = 253;
/// Conservative upper bound on an SSH username token.
pub const MAX_SSH_USER_CHARS: usize = 128;

/// Normalized SSH target extracted from a Launchpad search-to-connect query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedSshQuickTarget {
    /// Hostname, IPv4 literal, or unbracketed IPv6 literal.
    pub host: String,
    /// Validated TCP port (`1..=65535`), defaulting to [`DEFAULT_SSH_PORT`].
    pub port: u16,
    /// Optional SSH username (empty for `ssh host[:port]` forms).
    pub username: String,
}

/// Parse a Launchpad search query as an ad-hoc SSH target.
///
/// Accepted forms (leading/trailing ASCII spaces trimmed, internal ASCII spaces
/// collapsed after an optional case-insensitive `ssh` prefix):
/// - `user@host`
/// - `user@host:port`
/// - `ssh user@host`
/// - `ssh user@host:port`
/// - `ssh host`
/// - `ssh host:port`
/// - Bracketed IPv6 equivalents (`user@[::1]:2222`, `ssh [::1]:2222`, `ssh [::1]`)
///
/// Plain search strings without an `ssh ` prefix and without `@` (such as
/// `"prod"`, `"web-01"`, or `"db:5432"`) always return `None` so normal saved
/// connection filtering is never hijacked.
///
/// Rejects empty/whitespace-only inputs, control characters, extra tokens or
/// flags, leading `-` option-injection hosts/users, out-of-range or non-decimal
/// ports, and inputs exceeding [`MAX_SSH_QUERY_CHARS`]. Never panics.
#[must_use]
pub fn parse_ssh_quick_query(raw: &str) -> Option<ParsedSshQuickTarget> {
    // O(1) byte-length fast reject before scanning Unicode scalar values.
    if raw.len() > MAX_SSH_QUERY_CHARS.saturating_mul(4) {
        return None;
    }
    if raw.chars().count() > MAX_SSH_QUERY_CHARS {
        return None;
    }
    if raw.chars().any(char::is_control) {
        return None;
    }

    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    // Collect at most 3 tokens (bounded — no unbounded allocation).
    let mut tokens = trimmed.split_whitespace();
    let first = tokens.next()?;
    let second = tokens.next();
    if tokens.next().is_some() {
        // Extra arguments or flags (e.g. `ssh -i key user@host`).
        return None;
    }

    let (has_ssh_prefix, target_token) = match second {
        Some(target) => {
            if !first.eq_ignore_ascii_case("ssh") {
                return None;
            }
            (true, target)
        }
        None => (false, first),
    };

    let (username, host_port) = if let Some((user, rest)) = target_token.split_once('@') {
        if !is_valid_ssh_username(user) {
            return None;
        }
        (user, rest)
    } else if has_ssh_prefix {
        ("", target_token)
    } else {
        // Plain search term (no `ssh ` prefix and no `@`): keep filtering.
        return None;
    };

    let (host, port) = parse_host_port(host_port)?;

    Some(ParsedSshQuickTarget {
        host: host.to_owned(),
        port,
        username: username.to_owned(),
    })
}

/// Prefill the Quick Connect modal for an SSH target without initiating a
/// connection — the user still chooses authentication inside the dialog.
///
/// When switching `qc_kind` away from a non-SSH kind, arms
/// `qc_preserve_port_on_kind_change` so `QuickConnectForm`'s deferred
/// `changed kind` port-defaulting handler cannot overwrite a custom port (even
/// if that custom port happens to be `23` or `3389`).
pub(crate) fn prefill_quick_connect_ssh(ui: &crate::AppWindow, target: &ParsedSshQuickTarget) {
    if ui.get_qc_kind() != 0 {
        ui.set_qc_preserve_port_on_kind_change(true);
        ui.set_qc_kind(0);
    }
    ui.set_qc_host(SharedString::from(target.host.as_str()));
    ui.set_qc_port(SharedString::from(target.port.to_string()));
    ui.set_qc_username(SharedString::from(target.username.as_str()));
    ui.set_qc_secret(SharedString::default());
    ui.set_qc_passphrase(SharedString::default());
    ui.set_qc_save_as_connection(false);
    ui.set_quick_connect_open(true);
}

/// Format elapsed seconds between two Unix timestamps as `"just now"`,
/// `"Nm ago"`, `"Nh ago"`, or `"Nd ago"`.
#[must_use]
#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
pub(crate) fn relative_time_secs(now: i64, then: i64) -> String {
    let delta = (now - then).max(0);
    match delta {
        0..=59 => "just now".to_owned(),
        60..=3599 => format!("{}m ago", delta / 60),
        3600..=86399 => format!("{}h ago", delta / 3600),
        _ => format!("{}d ago", delta / 86400),
    }
}

/// Time-of-day Launchpad greeting bucketed by UTC hour.
#[must_use]
pub(crate) fn greeting_for_hour(hour_utc: u32) -> &'static str {
    match hour_utc {
        5..=11 => "Good morning.",
        12..=17 => "Good afternoon.",
        18..=22 => "Good evening.",
        _ => "Welcome back.",
    }
}

/// Coarse UTC-hour Launchpad greeting (works on both native and `wasm32`).
#[must_use]
pub(crate) fn current_greeting() -> String {
    let secs = crate::tree::now_secs().max(0) as u64;
    let hour_utc = ((secs / 3600) % 24) as u32;
    greeting_for_hour(hour_utc).to_owned()
}

/// Resolve a Launchpad `RecentItem` list index to its saved [`ConnectionId`].
#[must_use]
pub(crate) fn recent_id_at(items: &[RecentItem], idx: i32) -> Option<ConnectionId> {
    usize::try_from(idx)
        .ok()
        .and_then(|i| items.get(i))
        .and_then(|item| parse_connection_id(item.id.as_str()).ok())
}

/// Build a single [`RecentItem`] row for the Launchpad or `"+"` recents menu.
#[must_use]
pub(crate) fn recent_item_for(conn: &Connection, meta: String, status: &'static str) -> RecentItem {
    let (_, kind) = conn_host_kind(&conn.settings);
    RecentItem {
        id: connection_id_text(conn.id),
        name: SharedString::from(conn.name.clone()),
        meta: SharedString::from(meta),
        kind: SharedString::from(kind),
        status: SharedString::from(status),
    }
}

/// Search saved connections for the Launchpad search box (case-insensitive
/// substring match against name or formatted host/target, bounded by `limit`).
#[must_use]
pub(crate) fn search_launchpad_connections(
    connections: &[Connection],
    query: &str,
    limit: usize,
    status_for: impl Fn(ConnectionId) -> &'static str,
) -> Vec<RecentItem> {
    let q = query.trim().to_lowercase();
    if q.is_empty() {
        return Vec::new();
    }
    connections
        .iter()
        .filter(|c| {
            let (host, _) = conn_host_kind(&c.settings);
            c.name.to_lowercase().contains(&q) || host.to_lowercase().contains(&q)
        })
        .take(limit)
        .map(|conn| {
            let (host, _) = conn_host_kind(&conn.settings);
            let status = status_for(conn.id);
            recent_item_for(conn, host, status)
        })
        .collect()
}

/// Resolve `(ConnectionId, opened_at)` recents against the live connection
/// slice, formatting relative timestamps via [`relative_time_secs`].
#[must_use]
#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
pub(crate) fn build_recent_items(
    recents: &[(ConnectionId, i64)],
    connections: &[Connection],
    now: i64,
    limit: usize,
    status_for: impl Fn(ConnectionId) -> &'static str,
) -> Vec<RecentItem> {
    recents
        .iter()
        .filter_map(|&(id, opened_at)| {
            connections
                .iter()
                .find(|c| c.id == id)
                .map(|conn| (conn, opened_at))
        })
        .take(limit)
        .map(|(conn, opened_at)| {
            let status = status_for(conn.id);
            recent_item_for(conn, relative_time_secs(now, opened_at), status)
        })
        .collect()
}

fn is_valid_ssh_username(user: &str) -> bool {
    if user.is_empty() || user.starts_with('-') {
        return false;
    }
    if user.chars().count() > MAX_SSH_USER_CHARS {
        return false;
    }
    !user
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '@' | '/' | '\\' | ':'))
}

fn parse_host_port(host_port: &str) -> Option<(&str, u16)> {
    if host_port.is_empty() {
        return None;
    }

    if let Some(after_open) = host_port.strip_prefix('[') {
        let close_idx = after_open.find(']')?;
        let ipv6_str = &after_open[..close_idx];
        let rest = &after_open[close_idx + 1..];

        if ipv6_str.is_empty() || ipv6_str.len() > MAX_SSH_HOST_CHARS {
            return None;
        }
        ipv6_str.parse::<Ipv6Addr>().ok()?;

        let port = if rest.is_empty() {
            DEFAULT_SSH_PORT
        } else {
            let port_str = rest.strip_prefix(':')?;
            parse_strict_port(port_str)?
        };
        return Some((ipv6_str, port));
    }

    if host_port.contains('[') || host_port.contains(']') {
        return None;
    }

    let (host, port) = if let Some((h, p)) = host_port.split_once(':') {
        // Unbracketed IPv6 (multiple colons) is ambiguous with `:port`.
        if p.contains(':') {
            return None;
        }
        (h, parse_strict_port(p)?)
    } else {
        (host_port, DEFAULT_SSH_PORT)
    };

    if !is_valid_hostname(host) {
        return None;
    }
    Some((host, port))
}

fn is_valid_hostname(host: &str) -> bool {
    if host.is_empty() || host.len() > MAX_SSH_HOST_CHARS {
        return false;
    }
    // Reject option-injection (`-foo`) and leading dot / empty labels (`..`).
    if host.starts_with('-') || host.starts_with('.') || host.contains("..") {
        return false;
    }
    // Must contain at least one alphanumeric character (rejects "." or "_").
    if !host.bytes().any(|b| b.is_ascii_alphanumeric()) {
        return false;
    }
    host.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
}

fn parse_strict_port(port_str: &str) -> Option<u16> {
    if port_str.is_empty() || port_str.len() > 5 || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port = port_str.parse::<u16>().ok()?;
    if port == 0 {
        return None;
    }
    Some(port)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(username: &str, host: &str, port: u16) -> ParsedSshQuickTarget {
        ParsedSshQuickTarget {
            host: host.to_owned(),
            port,
            username: username.to_owned(),
        }
    }

    #[test]
    fn rejects_empty_and_whitespace() {
        assert_eq!(parse_ssh_quick_query(""), None);
        assert_eq!(parse_ssh_quick_query("   "), None);
        assert_eq!(parse_ssh_quick_query("\t"), None);
        assert_eq!(parse_ssh_quick_query("\n"), None);
        assert_eq!(parse_ssh_quick_query("ssh"), None);
        assert_eq!(parse_ssh_quick_query("ssh   "), None);
    }

    #[test]
    fn preserves_plain_search_terms() {
        assert_eq!(parse_ssh_quick_query("prod"), None);
        assert_eq!(parse_ssh_quick_query("web-01"), None);
        assert_eq!(parse_ssh_quick_query("10.0.4.11"), None);
        assert_eq!(parse_ssh_quick_query("db:5432"), None);
        assert_eq!(parse_ssh_quick_query("production web"), None);
        assert_eq!(parse_ssh_quick_query("rdp admin@host"), None);
    }

    #[test]
    fn parses_standard_ssh_forms() {
        assert_eq!(
            parse_ssh_quick_query("ops@web-01.example"),
            Some(target("ops", "web-01.example", 22))
        );
        assert_eq!(
            parse_ssh_quick_query("ops@10.0.4.11:2222"),
            Some(target("ops", "10.0.4.11", 2222))
        );
        assert_eq!(
            parse_ssh_quick_query("ssh prod-db"),
            Some(target("", "prod-db", 22))
        );
        assert_eq!(
            parse_ssh_quick_query("ssh prod-db:2222"),
            Some(target("", "prod-db", 2222))
        );
        assert_eq!(
            parse_ssh_quick_query("ssh ops@prod-db"),
            Some(target("ops", "prod-db", 22))
        );
        assert_eq!(
            parse_ssh_quick_query("ssh ops@prod-db:2222"),
            Some(target("ops", "prod-db", 2222))
        );
        assert_eq!(
            parse_ssh_quick_query("  SSH    ops@prod-db:65535  "),
            Some(target("ops", "prod-db", 65535))
        );
        assert_eq!(
            parse_ssh_quick_query("Ssh root@host_01:1"),
            Some(target("root", "host_01", 1))
        );
    }

    #[test]
    fn parses_bracketed_ipv6_forms() {
        assert_eq!(
            parse_ssh_quick_query("ops@[::1]:2222"),
            Some(target("ops", "::1", 2222))
        );
        assert_eq!(
            parse_ssh_quick_query("ops@[::1]"),
            Some(target("ops", "::1", 22))
        );
        assert_eq!(
            parse_ssh_quick_query("ssh [::1]:2222"),
            Some(target("", "::1", 2222))
        );
        assert_eq!(
            parse_ssh_quick_query("ssh [::1]"),
            Some(target("", "::1", 22))
        );
        assert_eq!(
            parse_ssh_quick_query("admin@[2001:db8::1]:2200"),
            Some(target("admin", "2001:db8::1", 2200))
        );
    }

    #[test]
    fn rejects_invalid_ports() {
        assert_eq!(parse_ssh_quick_query("ops@host:0"), None);
        assert_eq!(parse_ssh_quick_query("ops@host:65536"), None);
        assert_eq!(parse_ssh_quick_query("ops@host:999999"), None);
        assert_eq!(parse_ssh_quick_query("ops@host:abc"), None);
        assert_eq!(parse_ssh_quick_query("ops@host:"), None);
        assert_eq!(parse_ssh_quick_query("ops@host:+22"), None);
        assert_eq!(parse_ssh_quick_query("ops@host:-22"), None);
        assert_eq!(parse_ssh_quick_query("ssh [::1]:0"), None);
        assert_eq!(parse_ssh_quick_query("ssh [::1]:65536"), None);
        assert_eq!(parse_ssh_quick_query("ssh [::1]:"), None);
    }

    #[test]
    fn rejects_control_chars_option_injection_and_malformed_tokens() {
        // Control characters anywhere in the query.
        assert_eq!(parse_ssh_quick_query("ops@host\n"), None);
        assert_eq!(parse_ssh_quick_query("ops@host\r"), None);
        assert_eq!(parse_ssh_quick_query("ops@ho\0st"), None);
        assert_eq!(parse_ssh_quick_query("ssh\tops@host"), None);
        assert_eq!(parse_ssh_quick_query("ops\t@host"), None);
        assert_eq!(parse_ssh_quick_query("ssh ops@host\x1b"), None);

        // Option injection defense (leading `-` on host or user).
        assert_eq!(parse_ssh_quick_query("ssh -oProxyCommand=id"), None);
        assert_eq!(parse_ssh_quick_query("ops@-host"), None);
        assert_eq!(parse_ssh_quick_query("-ops@host"), None);

        // Empty user or empty host.
        assert_eq!(parse_ssh_quick_query("@host"), None);
        assert_eq!(parse_ssh_quick_query("ssh @host"), None);
        assert_eq!(parse_ssh_quick_query("ops@"), None);
        assert_eq!(parse_ssh_quick_query("ssh ops@"), None);
        assert_eq!(parse_ssh_quick_query("ops@:22"), None);
        assert_eq!(parse_ssh_quick_query("ssh :22"), None);

        // Extra arguments or flags.
        assert_eq!(parse_ssh_quick_query("ssh -i key.pem ops@host"), None);
        assert_eq!(parse_ssh_quick_query("ssh ops@host ls"), None);
        assert_eq!(parse_ssh_quick_query("ops@host extra"), None);

        // Malformed IPv6 and hostnames.
        assert_eq!(parse_ssh_quick_query("ssh ::1"), None);
        assert_eq!(parse_ssh_quick_query("ops@::1"), None);
        assert_eq!(parse_ssh_quick_query("ssh [::1"), None);
        assert_eq!(parse_ssh_quick_query("ssh ::1]"), None);
        assert_eq!(parse_ssh_quick_query("ssh []"), None);
        assert_eq!(parse_ssh_quick_query("ssh [not-an-ip]:22"), None);
        assert_eq!(parse_ssh_quick_query("ssh [::1]junk"), None);
        assert_eq!(parse_ssh_quick_query("a@b@c"), None);
        assert_eq!(parse_ssh_quick_query("ops@..host"), None);
        assert_eq!(parse_ssh_quick_query("ops@.host"), None);
        assert_eq!(parse_ssh_quick_query("ops@host/path"), None);
    }

    #[test]
    fn enforces_maximal_length_boundaries() {
        let max_user = "u".repeat(MAX_SSH_USER_CHARS);
        let max_host = "h".repeat(MAX_SSH_HOST_CHARS);
        let valid_max = format!("ssh {max_user}@{max_host}:2222");
        assert!(valid_max.chars().count() <= MAX_SSH_QUERY_CHARS);
        assert_eq!(
            parse_ssh_quick_query(&valid_max),
            Some(target(&max_user, &max_host, 2222))
        );

        // Over max user length (129).
        let over_user = format!("{}@example.com", "u".repeat(MAX_SSH_USER_CHARS + 1));
        assert_eq!(parse_ssh_quick_query(&over_user), None);

        // Over max host length (254).
        let over_host = format!("ops@{}", "h".repeat(MAX_SSH_HOST_CHARS + 1));
        assert_eq!(parse_ssh_quick_query(&over_host), None);

        // Exact max query length (512 chars with padding spaces) accepted; 513 rejected.
        let core = "ssh ops@host:2222";
        let pad_exact = MAX_SSH_QUERY_CHARS - core.len();
        let exact_query = format!("{}{core}", " ".repeat(pad_exact));
        assert_eq!(exact_query.chars().count(), MAX_SSH_QUERY_CHARS);
        assert_eq!(
            parse_ssh_quick_query(&exact_query),
            Some(target("ops", "host", 2222))
        );

        let over_query = format!("{}{core}", " ".repeat(pad_exact + 1));
        assert_eq!(over_query.chars().count(), MAX_SSH_QUERY_CHARS + 1);
        assert_eq!(parse_ssh_quick_query(&over_query), None);
    }
}
