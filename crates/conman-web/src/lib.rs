//! Authenticated browser composition for ConMan.

#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
mod application_mapping;
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
mod browser_application;

#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
mod terminal_mapping;

#[cfg(target_arch = "wasm32")]
mod wasm;

#[cfg(any(test, target_arch = "wasm32"))]
const WIRE_SCHEMA: u32 = cm_web_protocol::SCHEMA_VERSION;

#[cfg(any(test, target_arch = "wasm32"))]
fn validate_manifest_identity(
    compiled_build_id: &str,
    manifest_build_id: &str,
    manifest_schema: u32,
) -> Result<(), ManifestIdentityError> {
    if !is_sha256_hex(compiled_build_id) {
        return Err(ManifestIdentityError::InvalidCompiledBuildId);
    }
    if manifest_schema != WIRE_SCHEMA {
        return Err(ManifestIdentityError::UnsupportedSchema);
    }
    if !is_sha256_hex(manifest_build_id) || manifest_build_id != compiled_build_id {
        return Err(ManifestIdentityError::BuildMismatch);
    }
    Ok(())
}

#[cfg(any(test, target_arch = "wasm32"))]
fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

#[cfg(any(test, target_arch = "wasm32"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ManifestIdentityError {
    InvalidCompiledBuildId,
    UnsupportedSchema,
    BuildMismatch,
}

#[cfg(target_arch = "wasm32")]
impl ManifestIdentityError {
    const fn message(self) -> &'static str {
        match self {
            Self::InvalidCompiledBuildId => "compiled browser build identity is invalid",
            Self::UnsupportedSchema => "unsupported gateway schema; reload the application",
            Self::BuildMismatch => "browser and gateway builds differ; reload the application",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{ManifestIdentityError as Error, is_sha256_hex, validate_manifest_identity};

    const BUILD: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn accepts_only_matching_schema_two_identity() {
        assert!(validate_manifest_identity(BUILD, BUILD, 2).is_ok());
    }

    #[test]
    fn rejects_build_and_schema_mismatches() {
        let different = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
        assert_eq!(
            validate_manifest_identity(BUILD, different, 2),
            Err(Error::BuildMismatch)
        );
        assert_eq!(
            validate_manifest_identity(BUILD, BUILD, 1),
            Err(Error::UnsupportedSchema)
        );
    }

    #[test]
    fn requires_lowercase_sha256_build_ids() {
        assert!(is_sha256_hex(BUILD));
        assert!(!is_sha256_hex(
            "ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789"
        ));
        assert!(!is_sha256_hex("dev"));
    }
}
