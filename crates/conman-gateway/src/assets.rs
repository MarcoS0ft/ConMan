//! Startup validation and immutable serving table for an assembled P13.5
//! package. Runtime routes exist only when the private package index names
//! them and every indexed byte matches its digest.

use std::{
    collections::{HashMap, HashSet},
    fs,
    io::Read,
    path::Path,
    sync::Arc,
};

use serde::Deserialize;
use sha2::{Digest, Sha256};
use thiserror::Error;

use cm_web_protocol::{AssetManifestDto, BuildId};

const INDEX_PATH: &str = "private/package-index.json";
const PUBLIC_PATH: &str = "private/public-manifest.json";
const GATEWAY_PATH: &str = "bin/conman-gateway";
const MAX_INDEX_BYTES: usize = 128 * 1024;
const MAX_PUBLIC_BYTES: usize = 64 * 1024;
const MAX_PACKAGE_BYTES: usize = 128 * 1024 * 1024;
const MAX_FILE_BYTES: usize = 64 * 1024 * 1024;
const REQUIRED_ROUTES: [&str; 6] = [
    "/",
    "/assets/auth-protocol.mjs",
    "/assets/bootstrap.css",
    "/assets/bootstrap.js",
    "/assets/pkg/conman_web.js",
    "/assets/pkg/conman_web_bg.wasm",
];

#[derive(Debug, Error)]
pub(crate) enum PackageError {
    #[error("browser package is unavailable or invalid")]
    Invalid,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PackageIndex {
    format: u32,
    build_id: BuildId,
    schema: u32,
    gateway: GatewayRecord,
    assets: Vec<AssetRecord>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct GatewayRecord {
    file: String,
    sha256: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AssetRecord {
    route: String,
    file: String,
    sha256: String,
    mime: String,
    encoding: String,
}

/// Bounded in-memory public assets, fully verified before a listener starts.
#[derive(Debug, Clone)]
pub(crate) struct VerifiedPackage {
    build_id: BuildId,
    manifest: AssetManifestDto,
    assets: HashMap<String, Arc<Asset>>,
}

#[derive(Debug)]
pub(crate) struct Asset {
    pub(crate) bytes: Box<[u8]>,
    pub(crate) content_type: &'static str,
    pub(crate) etag: String,
}

pub(crate) struct AssetBody(Arc<Asset>);

impl AssetBody {
    pub(crate) fn new(asset: Arc<Asset>) -> Self {
        Self(asset)
    }
}

impl AsRef<[u8]> for AssetBody {
    fn as_ref(&self) -> &[u8] {
        &self.0.bytes
    }
}

impl VerifiedPackage {
    #[cfg(test)]
    pub(crate) fn test_package() -> Self {
        let build_id: BuildId =
            serde_json::from_str(&format!("\"{}\"", "a".repeat(64))).expect("test build ID");
        let mut assets = HashMap::new();
        for (route, content_type, bytes) in [
            ("/", "text/html; charset=utf-8", b"test index".as_slice()),
            (
                "/assets/bootstrap.js",
                "text/javascript; charset=utf-8",
                b"export {};".as_slice(),
            ),
        ] {
            let digest = hex_sha256(bytes);
            assets.insert(
                route.to_owned(),
                Arc::new(Asset {
                    bytes: bytes.into(),
                    content_type,
                    etag: format!("\"{digest}\""),
                }),
            );
        }
        Self {
            manifest: AssetManifestDto {
                build_id: build_id.clone(),
                schema: cm_web_protocol::SCHEMA_VERSION,
                asset_hashes: Vec::new(),
            },
            build_id,
            assets,
        }
    }

    pub(crate) fn load(
        root: &Path,
        expected_build: &str,
        executable: &Path,
    ) -> Result<Self, PackageError> {
        let root = fs::canonicalize(root).map_err(|_| PackageError::Invalid)?;
        if !root.is_dir() || !valid_build_id(expected_build) {
            return Err(PackageError::Invalid);
        }
        let index_bytes = read_regular_bounded(&root, INDEX_PATH, MAX_INDEX_BYTES)?;
        let public_bytes = read_regular_bounded(&root, PUBLIC_PATH, MAX_PUBLIC_BYTES)?;
        let index: PackageIndex =
            serde_json::from_slice(&index_bytes).map_err(|_| PackageError::Invalid)?;
        if index.format != 1
            || index.schema != 1
            || index.assets.is_empty()
            || index.assets.len() > 512
            || index.build_id.as_str() != expected_build
            || index.gateway.file != GATEWAY_PATH
        {
            return Err(PackageError::Invalid);
        }
        if !valid_build_id(&index.gateway.sha256) {
            return Err(PackageError::Invalid);
        }
        let executable = fs::canonicalize(executable).map_err(|_| PackageError::Invalid)?;
        let executable_bytes = read_file_bounded(&executable, MAX_FILE_BYTES)?;
        if executable_bytes.len() > MAX_FILE_BYTES
            || hex_sha256(&executable_bytes) != index.gateway.sha256
        {
            return Err(PackageError::Invalid);
        }
        drop(executable_bytes);

        let gateway_bytes = read_regular_bounded(&root, GATEWAY_PATH, MAX_FILE_BYTES)?;
        if hex_sha256(&gateway_bytes) != index.gateway.sha256 {
            return Err(PackageError::Invalid);
        }

        let mut used = index_bytes
            .len()
            .checked_add(public_bytes.len())
            .and_then(|size| size.checked_add(gateway_bytes.len()))
            .ok_or(PackageError::Invalid)?;
        let mut expected_files = HashSet::with_capacity(index.assets.len() + 3);
        expected_files.insert(INDEX_PATH.to_owned());
        expected_files.insert(PUBLIC_PATH.to_owned());
        expected_files.insert(GATEWAY_PATH.to_owned());
        for item in &index.assets {
            expected_files.insert(item.file.clone());
        }
        if enumerate_package_files(&root)? != expected_files {
            return Err(PackageError::Invalid);
        }
        let mut routes = HashMap::with_capacity(index.assets.len());
        let mut hashes = vec![index.gateway.sha256.clone()];
        let mut previous_route: Option<String> = None;
        for item in index.assets {
            let expected_file = if item.route == "/" {
                "assets/index.html".to_owned()
            } else {
                item.route
                    .strip_prefix('/')
                    .ok_or(PackageError::Invalid)?
                    .to_owned()
            };
            let content_type = expected_mime(&item.route).ok_or(PackageError::Invalid)?;
            if item.file != expected_file
                || item.mime != content_type
                || item.encoding != "identity"
                || !valid_route(&item.route)
                || !valid_build_id(&item.sha256)
                || previous_route
                    .as_ref()
                    .is_some_and(|previous| previous >= &item.route)
            {
                return Err(PackageError::Invalid);
            }
            previous_route = Some(item.route.clone());
            let bytes = read_regular_bounded(&root, &item.file, MAX_FILE_BYTES)?;
            if hex_sha256(&bytes) != item.sha256 {
                return Err(PackageError::Invalid);
            }
            used = used.checked_add(bytes.len()).ok_or(PackageError::Invalid)?;
            if used > MAX_PACKAGE_BYTES {
                return Err(PackageError::Invalid);
            }
            let etag = format!("\"{}\"", item.sha256);
            hashes.push(item.sha256);
            if routes
                .insert(
                    item.route,
                    Arc::new(Asset {
                        bytes: bytes.into_boxed_slice(),
                        content_type,
                        etag,
                    }),
                )
                .is_some()
            {
                return Err(PackageError::Invalid);
            }
        }
        if !routes.contains_key("/") {
            return Err(PackageError::Invalid);
        }
        if REQUIRED_ROUTES
            .iter()
            .any(|route| !routes.contains_key(*route))
        {
            return Err(PackageError::Invalid);
        }
        hashes.sort();
        let manifest: AssetManifestDto =
            serde_json::from_slice(&public_bytes).map_err(|_| PackageError::Invalid)?;
        if manifest.build_id != index.build_id
            || manifest.schema != cm_web_protocol::SCHEMA_VERSION
            || manifest
                .asset_hashes
                .iter()
                .map(|hash| hash.as_str())
                .collect::<Vec<_>>()
                != hashes.iter().map(String::as_str).collect::<Vec<_>>()
        {
            return Err(PackageError::Invalid);
        }
        cm_web_protocol::parse_asset_manifest(&public_bytes).map_err(|_| PackageError::Invalid)?;
        Ok(Self {
            build_id: index.build_id,
            manifest,
            assets: routes,
        })
    }

    pub(crate) fn build_id(&self) -> &BuildId {
        &self.build_id
    }
    pub(crate) fn manifest(&self) -> &AssetManifestDto {
        &self.manifest
    }
    pub(crate) fn get(&self, route: &str) -> Option<Arc<Asset>> {
        self.assets.get(route).cloned()
    }
}

fn read_regular_bounded(root: &Path, relative: &str, cap: usize) -> Result<Vec<u8>, PackageError> {
    let rel = Path::new(relative);
    if rel.is_absolute()
        || rel
            .components()
            .any(|part| !matches!(part, std::path::Component::Normal(_)))
    {
        return Err(PackageError::Invalid);
    }
    let root = fs::canonicalize(root).map_err(|_| PackageError::Invalid)?;
    let mut candidate = root.to_path_buf();
    for component in rel.components() {
        candidate.push(component.as_os_str());
        let metadata = fs::symlink_metadata(&candidate).map_err(|_| PackageError::Invalid)?;
        if metadata.file_type().is_symlink() {
            return Err(PackageError::Invalid);
        }
    }
    let canonical_parent = candidate
        .parent()
        .ok_or(PackageError::Invalid)?
        .canonicalize()
        .map_err(|_| PackageError::Invalid)?;
    if !canonical_parent.starts_with(&root) {
        return Err(PackageError::Invalid);
    }
    read_nofollow_bounded(&candidate, cap)
}

fn read_file_bounded(candidate: &Path, cap: usize) -> Result<Vec<u8>, PackageError> {
    read_nofollow_bounded(candidate, cap)
}

fn read_nofollow_bounded(candidate: &Path, cap: usize) -> Result<Vec<u8>, PackageError> {
    let mut file = cm_platform::secure_temp::open_regular_file_nofollow(candidate)
        .map_err(|_| PackageError::Invalid)?;
    let metadata = file.metadata().map_err(|_| PackageError::Invalid)?;
    if !metadata.is_file() || metadata.len() > cap as u64 {
        return Err(PackageError::Invalid);
    }
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(metadata.len() as usize)
        .map_err(|_| PackageError::Invalid)?;
    file.by_ref()
        .take((cap as u64).saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|_| PackageError::Invalid)?;
    if bytes.len() > cap || bytes.len() as u64 != metadata.len() {
        return Err(PackageError::Invalid);
    }
    Ok(bytes)
}

fn enumerate_package_files(root: &Path) -> Result<HashSet<String>, PackageError> {
    let mut files = HashSet::with_capacity(64);
    let mut pending = vec![root.to_path_buf()];
    let mut entries_seen = 0usize;
    while let Some(directory) = pending.pop() {
        for entry in fs::read_dir(&directory).map_err(|_| PackageError::Invalid)? {
            entries_seen = entries_seen.checked_add(1).ok_or(PackageError::Invalid)?;
            if entries_seen > 2048 {
                return Err(PackageError::Invalid);
            }
            let entry = entry.map_err(|_| PackageError::Invalid)?;
            let path = entry.path();
            let metadata = fs::symlink_metadata(&path).map_err(|_| PackageError::Invalid)?;
            if metadata.file_type().is_symlink() {
                return Err(PackageError::Invalid);
            }
            if metadata.is_dir() {
                pending.push(path);
            } else if metadata.is_file() {
                let relative = path.strip_prefix(root).map_err(|_| PackageError::Invalid)?;
                let relative = relative
                    .components()
                    .map(|part| match part {
                        std::path::Component::Normal(value) => {
                            value.to_str().ok_or(PackageError::Invalid)
                        }
                        _ => Err(PackageError::Invalid),
                    })
                    .collect::<Result<Vec<_>, _>>()?
                    .join("/");
                files.insert(relative);
            } else {
                return Err(PackageError::Invalid);
            }
        }
    }
    Ok(files)
}

fn expected_mime(route: &str) -> Option<&'static str> {
    match route {
        "/" => Some("text/html; charset=utf-8"),
        "/assets/bootstrap.js" | "/assets/auth-protocol.mjs" | "/assets/pkg/conman_web.js" => {
            Some("text/javascript; charset=utf-8")
        }
        "/assets/bootstrap.css" => Some("text/css; charset=utf-8"),
        "/assets/pkg/conman_web_bg.wasm" => Some("application/wasm"),
        value if value.starts_with("/assets/pkg/snippets/") && value.ends_with(".js") => {
            Some("text/javascript; charset=utf-8")
        }
        _ => None,
    }
}

fn valid_route(route: &str) -> bool {
    route == "/"
        || (route.len() <= 1024
            && route.starts_with('/')
            && route.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'.' | b'_' | b'-' | b'~')
            })
            && route
                .split('/')
                .skip(1)
                .all(|part| !part.is_empty() && part != "." && part != ".."))
}

fn valid_build_id(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn hex_sha256(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut result = String::with_capacity(64);
    for byte in Sha256::digest(bytes) {
        let _ = write!(result, "{byte:02x}");
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(1);

    struct TempPackage(PathBuf);

    impl TempPackage {
        fn new(label: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "conman-g3b-assets-{label}-{}",
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        fn root(&self) -> &Path {
            &self.0
        }

        fn write_fixture(&self, include_auth: bool) -> (PathBuf, String) {
            let build_id = "a".repeat(64);
            let executable = self.0.join(GATEWAY_PATH);
            fs::create_dir_all(executable.parent().unwrap()).unwrap();
            fs::write(&executable, b"verified fixture executable").unwrap();
            let gateway_digest = hex_sha256(b"verified fixture executable");
            let mut assets = vec![
                (
                    "/",
                    "assets/index.html",
                    "text/html; charset=utf-8",
                    b"<html></html>".as_slice(),
                ),
                (
                    "/assets/bootstrap.js",
                    "assets/bootstrap.js",
                    "text/javascript; charset=utf-8",
                    b"export {};".as_slice(),
                ),
                (
                    "/assets/bootstrap.css",
                    "assets/bootstrap.css",
                    "text/css; charset=utf-8",
                    b"body{}".as_slice(),
                ),
                (
                    "/assets/pkg/conman_web.js",
                    "assets/pkg/conman_web.js",
                    "text/javascript; charset=utf-8",
                    b"export {};".as_slice(),
                ),
                (
                    "/assets/pkg/conman_web_bg.wasm",
                    "assets/pkg/conman_web_bg.wasm",
                    "application/wasm",
                    b"\0asm\x01\0\0\0".as_slice(),
                ),
            ];
            if include_auth {
                assets.push((
                    "/assets/auth-protocol.mjs",
                    "assets/auth-protocol.mjs",
                    "text/javascript; charset=utf-8",
                    b"export {};".as_slice(),
                ));
            }
            assets.sort_by_key(|(route, ..)| *route);
            let mut records = Vec::new();
            let mut digests = vec![gateway_digest.clone()];
            for (route, file, mime, bytes) in &assets {
                let path = self.0.join(file);
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                fs::write(&path, bytes).unwrap();
                let digest = hex_sha256(bytes);
                digests.push(digest.clone());
                records.push(serde_json::json!({
                    "route": route,
                    "file": file,
                    "sha256": digest,
                    "mime": mime,
                    "encoding": "identity"
                }));
            }
            fs::create_dir_all(self.0.join("private")).unwrap();
            fs::write(
                self.0.join(INDEX_PATH),
                serde_json::to_vec(&serde_json::json!({
                    "format": 1,
                    "build_id": build_id,
                    "schema": 1,
                    "gateway": {"file": GATEWAY_PATH, "sha256": gateway_digest},
                    "assets": records,
                }))
                .unwrap(),
            )
            .unwrap();
            digests.sort();
            fs::write(
                self.0.join(PUBLIC_PATH),
                serde_json::to_vec(&serde_json::json!({
                    "build_id": build_id,
                    "schema": cm_web_protocol::SCHEMA_VERSION,
                    "asset_hashes": digests,
                }))
                .unwrap(),
            )
            .unwrap();
            (executable, build_id)
        }
    }

    impl Drop for TempPackage {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn package_loader_requires_auth_asset_and_exact_indexed_file_inventory() {
        let package = TempPackage::new("positive");
        let (executable, build_id) = package.write_fixture(true);
        let verified = VerifiedPackage::load(package.root(), &build_id, &executable).unwrap();
        let auth_asset = verified.get("/assets/auth-protocol.mjs").unwrap();
        assert_eq!(
            auth_asset.etag,
            format!("\"{}\"", hex_sha256(b"export {};"))
        );

        let missing = TempPackage::new("missing-auth");
        let (missing_executable, missing_build) = missing.write_fixture(false);
        assert!(
            VerifiedPackage::load(missing.root(), &missing_build, &missing_executable).is_err()
        );

        fs::write(package.root().join("assets/unindexed.txt"), b"extra").unwrap();
        assert!(VerifiedPackage::load(package.root(), &build_id, &executable).is_err());
        fs::remove_file(package.root().join("assets/unindexed.txt")).unwrap();
        fs::write(package.root().join("assets/auth-protocol.mjs"), b"changed").unwrap();
        assert!(VerifiedPackage::load(package.root(), &build_id, &executable).is_err());
    }
}
