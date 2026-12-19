//! Shared SSH Advanced profile-field validation for native and browser UI consumers.

use cm_core::SshSettings;

/// Per-field inline validation errors for the SSH "Advanced" editor section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SshAdvancedValidationError {
    pub(crate) keepalive_error: Option<String>,
    pub(crate) startup_command_error: Option<String>,
}

impl SshAdvancedValidationError {
    /// Returns the first error message for general error banners / summaries.
    #[must_use]
    pub(crate) fn summary(&self) -> &str {
        self.keepalive_error
            .as_deref()
            .or(self.startup_command_error.as_deref())
            .unwrap_or("")
    }
}

impl std::fmt::Display for SshAdvancedValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.summary())
    }
}

/// Parses and validates the SSH keepalive input string.
///
/// Empty or whitespace-only input maps to `Ok(None)` (disabled). Non-numeric
/// or out-of-range input returns a user-facing inline validation message naming
/// the allowed [`SshSettings::KEEPALIVE_MIN_SECS`]..=[`SshSettings::KEEPALIVE_MAX_SECS`]
/// range.
pub(crate) fn parse_ssh_keepalive_secs(raw: &str) -> Result<Option<u16>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let parsed = trimmed.parse::<u16>().map_err(|_| {
        format!(
            "Keep-alive interval must be a whole number ({}–{} seconds), or leave blank to disable.",
            SshSettings::KEEPALIVE_MIN_SECS,
            SshSettings::KEEPALIVE_MAX_SECS,
        )
    })?;
    SshSettings::validate_keepalive_secs(Some(parsed)).map_err(|_| {
        format!(
            "Keep-alive interval must be {}–{} seconds, or leave blank to disable.",
            SshSettings::KEEPALIVE_MIN_SECS,
            SshSettings::KEEPALIVE_MAX_SECS,
        )
    })?;
    Ok(Some(parsed))
}

/// Normalizes and validates the SSH startup command input string.
///
/// Empty input normalizes to `Ok(None)`. Over-limit
/// (`> SshSettings::STARTUP_COMMAND_MAX_BYTES`) or control/line-break
/// characters are rejected with a clear inline error and never truncated
/// silently.
pub(crate) fn parse_ssh_startup_command(raw: &str) -> Result<Option<String>, String> {
    let normalized = SshSettings::normalize_startup_command(Some(raw.to_owned()));
    SshSettings::validate_startup_command(normalized.as_deref()).map_err(|e| e.to_string())?;
    Ok(normalized)
}

/// Validates both SSH Advanced fields so both inline messages can be surfaced
/// together on save failure.
pub(crate) fn validate_ssh_advanced_fields(
    keepalive_raw: &str,
    startup_command_raw: &str,
) -> Result<(Option<u16>, Option<String>), SshAdvancedValidationError> {
    let keepalive = parse_ssh_keepalive_secs(keepalive_raw);
    let startup_command = parse_ssh_startup_command(startup_command_raw);
    match (keepalive, startup_command) {
        (Ok(k), Ok(cmd)) => Ok((k, cmd)),
        (k_res, cmd_res) => Err(SshAdvancedValidationError {
            keepalive_error: k_res.err(),
            startup_command_error: cmd_res.err(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keepalive_accepts_empty_whitespace_and_bounds() {
        assert_eq!(parse_ssh_keepalive_secs(""), Ok(None));
        assert_eq!(parse_ssh_keepalive_secs("   "), Ok(None));
        assert_eq!(
            parse_ssh_keepalive_secs(&SshSettings::KEEPALIVE_MIN_SECS.to_string()),
            Ok(Some(SshSettings::KEEPALIVE_MIN_SECS))
        );
        assert_eq!(
            parse_ssh_keepalive_secs(&format!(" {} ", SshSettings::KEEPALIVE_MAX_SECS)),
            Ok(Some(SshSettings::KEEPALIVE_MAX_SECS))
        );
    }

    #[test]
    fn keepalive_rejects_non_numeric_and_out_of_range_with_range_hint() {
        let range = format!(
            "{}–{}",
            SshSettings::KEEPALIVE_MIN_SECS,
            SshSettings::KEEPALIVE_MAX_SECS
        );
        for bad in ["abc", "-5", "0", "5", "9", "3601", "99999"] {
            let err = parse_ssh_keepalive_secs(bad).expect_err("must reject invalid keepalive");
            assert!(
                err.contains(&range),
                "error for {bad:?} must mention {range}, got: {err}"
            );
        }
    }

    #[test]
    fn startup_command_accepts_empty_and_maximal_and_rejects_invalid() {
        assert_eq!(parse_ssh_startup_command(""), Ok(None));
        let exact = "x".repeat(SshSettings::STARTUP_COMMAND_MAX_BYTES);
        assert_eq!(parse_ssh_startup_command(&exact), Ok(Some(exact)));

        let too_long = "x".repeat(SshSettings::STARTUP_COMMAND_MAX_BYTES + 1);
        let err = parse_ssh_startup_command(&too_long).expect_err("over-limit must fail");
        assert!(
            err.contains(&SshSettings::STARTUP_COMMAND_MAX_BYTES.to_string()),
            "over-limit error must mention byte limit, got: {err}"
        );

        for bad in ["echo hi\n", "echo hi\r", "echo\x00hi", "echo\u{2028}hi"] {
            let err = parse_ssh_startup_command(bad).expect_err("control/linebreak must fail");
            assert!(
                err.contains("single line") || err.contains("control"),
                "control-char error must explain reason, got: {err}"
            );
        }
    }

    #[test]
    fn validate_both_collects_both_errors_when_both_invalid() {
        let err = validate_ssh_advanced_fields("5", "bad\ncmd").expect_err("must fail");
        assert!(err.keepalive_error.is_some());
        assert!(err.startup_command_error.is_some());
    }
}
