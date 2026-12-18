use std::env;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Pinned ghostty commit. Update this to pull a newer version.
const GHOSTTY_REPO: &str = "https://github.com/ghostty-org/ghostty.git";
const GHOSTTY_COMMIT: &str = "fdbf9ff3a31d7531b691cb49c98fc465a1a503a0";

#[derive(Clone, Copy)]
enum LinkMode {
    Dynamic,
    Static,
}

impl LinkMode {
    fn current() -> Self {
        if cfg!(feature = "link-dynamic") {
            Self::Dynamic
        } else {
            Self::Static
        }
    }

    fn artifact_kind(self) -> &'static str {
        match self {
            Self::Dynamic => "shared library",
            Self::Static => "static library",
        }
    }

    fn matches_library(self, target: &str, file_name: &str) -> bool {
        match self {
            Self::Dynamic => {
                if target.contains("darwin") {
                    file_name.starts_with("libghostty-vt") && file_name.ends_with(".dylib")
                } else if target.contains("windows") {
                    file_name == "ghostty-vt.lib"
                        || file_name == "ghostty-vt.dll"
                        || file_name == "libghostty-vt.dll.lib"
                        || file_name == "libghostty-vt.dll.a"
                } else {
                    file_name == "libghostty-vt.so" || file_name.starts_with("libghostty-vt.so.")
                }
            }
            Self::Static => {
                if target.contains("windows") {
                    file_name == "ghostty-vt-static.lib"
                } else {
                    file_name == "libghostty-vt.a"
                }
            }
        }
    }

    #[cfg(feature = "pkg-config")]
    fn pkg_config_name(self) -> &'static str {
        match self {
            Self::Dynamic => "libghostty-vt",
            Self::Static => "libghostty-vt-static",
        }
    }
}

fn main() {
    // docs.rs has no Zig toolchain. The checked-in bindings in src/bindings.rs
    // are enough for generating documentation, so skip the entire native
    // build when running under docs.rs.
    if env::var("DOCS_RS").is_ok() {
        return;
    }

    let link_mode = LinkMode::current();

    println!("cargo:rerun-if-env-changed=LIBGHOSTTY_VT_SYS_OPTIMIZE");
    println!("cargo:rerun-if-env-changed=LIBGHOSTTY_VT_SYS_CPU");
    println!("cargo:rerun-if-env-changed=GHOSTTY_SOURCE_DIR");
    println!("cargo:rerun-if-env-changed=GHOSTTY_ZIG_SYSTEM_DIR");
    println!("cargo:rerun-if-env-changed=LIBGHOSTTY_VT_SYS_CACHE_ROOT");
    println!("cargo:rerun-if-env-changed=TARGET");
    println!("cargo:rerun-if-env-changed=HOST");
    println!("cargo:rerun-if-env-changed=DEBUG");
    println!("cargo:rerun-if-env-changed=OPT_LEVEL");
    println!("cargo:rerun-if-changed=crates/libghostty-vt-sys/build.rs");

    // An explicit source override should stay authoritative even when the
    // pkg-config feature is enabled, so local Ghostty checkouts remain easy to
    // test against.
    if env::var_os("GHOSTTY_SOURCE_DIR").is_some() {
        build_vendored(link_mode);
        return;
    }

    // When the pkg-config feature is enabled, prefer an installed library over
    // fetching Ghostty. libghostty is pre-1.0, so this crate intentionally does
    // not promise compatibility with every installed C API revision.
    #[cfg(feature = "pkg-config")]
    if try_pkg_config(link_mode) {
        return;
    }

    build_vendored(link_mode);
}

/// Build libghostty-vt from source via zig. The zig build itself generates
/// shared and static artifacts plus pkg-config files in `share/pkgconfig/`.
fn build_vendored(link_mode: LinkMode) {
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR must be set"));
    let target = env::var("TARGET").expect("TARGET must be set");
    let host = env::var("HOST").expect("HOST must be set");

    // Locate ghostty source: env override > fetch into OUT_DIR.
    let ghostty_dir = match env::var("GHOSTTY_SOURCE_DIR") {
        Ok(dir) => {
            let p = PathBuf::from(dir);
            assert!(
                p.join("build.zig").exists(),
                "GHOSTTY_SOURCE_DIR does not contain build.zig: {}",
                p.display()
            );
            p
        }
        Err(_) => fetch_ghostty(&out_dir),
    };

    // Build libghostty-vt via zig.
    let install_prefix = out_dir.join("ghostty-install");
    let cache_root = parse_cache_root(env::var_os("LIBGHOSTTY_VT_SYS_CACHE_ROOT"));
    let (zig_cache_dir, zig_global_cache_dir) =
        zig_cache_dirs(&out_dir, cache_root.as_deref());

    let optimize = zig_optimize_mode();

    let mut build = Command::new("zig");
    build
        .arg("build")
        .arg("-Demit-lib-vt")
        .arg(format!("-Doptimize={optimize}"))
        .arg("-Demit-xcframework=false")
        .arg("-Dapp-runtime=none")
        .arg("--prefix")
        .arg(&install_prefix)
        .arg("--cache-dir")
        .arg(&zig_cache_dir)
        .arg("--global-cache-dir")
        .arg(&zig_global_cache_dir)
        .current_dir(&ghostty_dir);

    // ConMan patch: build a *portable* libghostty-vt. By default the Zig
    // library is compiled for the `x86_64_v3` baseline (AVX2/BMI2/FMA — every
    // x86-64 CPU since ~2013/Haswell) or the generic ARMv8-A `baseline` on
    // aarch64 instead of the build host's native microarchitecture. A native
    // build on a bleeding-edge CPU (e.g. Zen 5 or Apple M4) emits extra
    // instructions that can crash on older x86-64/ARM64 targets. Overridable
    // via `LIBGHOSTTY_VT_SYS_CPU` (any Zig CPU model: `native`, `baseline`,
    // `x86_64_v2`, `x86_64_v4`, …).
    if let Some(cpu) = zig_cpu_model(&target) {
        build.arg(format!("-Dcpu={cpu}"));
    }

    // Package managers can provide Ghostty's Zig package cache ahead of time
    // and ask Zig to resolve packages from that immutable store path instead
    // of fetching during this Cargo build script.
    if let Ok(dir) = env::var("GHOSTTY_ZIG_SYSTEM_DIR") {
        assert!(
            !dir.is_empty(),
            "GHOSTTY_ZIG_SYSTEM_DIR must not be empty when set"
        );
        let zig_system_dir = PathBuf::from(dir);
        assert!(
            zig_system_dir.exists(),
            "GHOSTTY_ZIG_SYSTEM_DIR does not exist: {}",
            zig_system_dir.display()
        );
        build
            .arg("--system")
            .arg(&zig_system_dir);
    }

    // Only pass -Dtarget when cross-compiling. For native builds, let zig
    // auto-detect the host (matches how ghostty's own CMakeLists.txt works).
    if target != host {
        let zig_target = zig_target(&target);
        build.arg(format!("-Dtarget={zig_target}"));
    }

    run_zig_build(
        build,
        &[zig_cache_dir.as_path(), zig_global_cache_dir.as_path()],
    );

    let lib_dir = install_prefix.join("lib");
    let include_dir = install_prefix.join("include");
    let search_dirs = library_search_dirs(&target, &install_prefix);
    warn_unused_xcframework(&lib_dir);

    let has_requested_library = search_dirs.iter().any(|dir| {
        std::fs::read_dir(dir)
            .unwrap_or_else(|error| panic!("failed to read {}: {error}", dir.display()))
            .any(|entry| {
                let entry = entry.unwrap_or_else(|error| {
                    panic!("failed to read entry from {}: {error}", dir.display())
                });
                let file_name = entry.file_name();
                let Some(file_name) = file_name.to_str() else {
                    return false;
                };

                link_mode.matches_library(&target, file_name)
            })
    });
    assert!(
        has_requested_library,
        "expected libghostty-vt {} in one of {:?}",
        link_mode.artifact_kind(),
        search_dirs
    );
    assert!(
        include_dir.join("ghostty").join("vt.h").exists(),
        "expected header at {}",
        include_dir.join("ghostty").join("vt.h").display()
    );

    for dir in &search_dirs {
        println!("cargo:rustc-link-search=native={}", dir.display());
    }
    match link_mode {
        LinkMode::Dynamic => println!("cargo:rustc-link-lib=dylib=ghostty-vt"),
        LinkMode::Static => println!("cargo:rustc-link-lib=static=ghostty-vt"),
    }
    emit_include_metadata(&[include_dir]);
}

fn warn_unused_xcframework(lib_dir: &Path) {
    let xcframework = lib_dir.join("ghostty-vt.xcframework");
    if xcframework.exists() {
        println!(
            "cargo:warning=unused libghostty-vt XCFramework emitted at {}; Cargo links the dylib or archive directly",
            xcframework.display()
        );
    }
}

fn parse_cache_root(raw: Option<std::ffi::OsString>) -> Option<PathBuf> {
    let raw = raw?;
    if raw.is_empty() || raw.to_str().is_some_and(|text| text.trim().is_empty()) {
        return None;
    }
    let path = PathBuf::from(raw);
    assert!(
        path.is_absolute(),
        "LIBGHOSTTY_VT_SYS_CACHE_ROOT must be an absolute path when set (got '{}')",
        path.display()
    );
    Some(path)
}

fn zig_cache_dirs(out_dir: &Path, cache_root: Option<&Path>) -> (PathBuf, PathBuf) {
    match cache_root {
        Some(root) => {
            let build_identity = out_dir
                .parent()
                .and_then(Path::file_name)
                .filter(|identity| !identity.is_empty())
                .unwrap_or_else(|| {
                    panic!(
                        "OUT_DIR has no Cargo build identity component: {}",
                        out_dir.display()
                    )
                });
            // Zig's global cache also contains compiled build graphs. Sharing
            // it between Cargo's distinct libghostty builds can reuse a graph
            // tied to the other OUT_DIR and lose dependency named paths.
            (
                root.join("local").join(build_identity),
                root.join("global").join(build_identity),
            )
        }
        None => (
            out_dir.join("zig-cache"),
            out_dir.join("zig-global-cache"),
        ),
    }
}

#[cfg(feature = "pkg-config")]
fn try_pkg_config(link_mode: LinkMode) -> bool {
    let mut config = pkg_config::Config::new();
    let lib = match link_mode {
        LinkMode::Dynamic => config.probe(link_mode.pkg_config_name()),
        LinkMode::Static => config
            .statik(true)
            .cargo_metadata(false)
            .probe(link_mode.pkg_config_name()),
    };
    let lib = match lib {
        Ok(lib) => lib,
        Err(_) => return false,
    };

    if let LinkMode::Static = link_mode {
        emit_static_pkg_config_metadata(&lib);
    }
    emit_include_metadata(&lib.include_paths);
    true
}

#[cfg(feature = "pkg-config")]
fn emit_static_pkg_config_metadata(lib: &pkg_config::Library) {
    for path in &lib.link_paths {
        println!("cargo:rustc-link-search=native={}", path.display());
    }
    for path in &lib.link_files {
        if let Some(parent) = path.parent() {
            println!("cargo:rustc-link-search=native={}", parent.display());
        }
    }
    for path in &lib.framework_paths {
        println!("cargo:rustc-link-search=framework={}", path.display());
    }
    for framework in &lib.frameworks {
        println!("cargo:rustc-link-lib=framework={framework}");
    }

    println!("cargo:rustc-link-lib=static=ghostty-vt");
    for library in &lib.libs {
        if library != "ghostty-vt" {
            println!("cargo:rustc-link-lib={library}");
        }
    }
    for args in &lib.ld_args {
        if !args.is_empty() {
            println!("cargo:rustc-link-arg=-Wl,{}", args.join(","));
        }
    }
}

fn emit_include_metadata(include_paths: &[PathBuf]) {
    if include_paths.is_empty() {
        return;
    }

    let joined = env::join_paths(include_paths)
        .unwrap_or_else(|error| panic!("failed to join include paths for cargo metadata: {error}"));
    println!("cargo:include={}", joined.to_string_lossy());
}

/// Decide which Zig `OptimizeMode` to pass to `zig build`.
///
/// The `LIBGHOSTTY_VT_SYS_OPTIMIZE` environment variable overrides this unconditionally; accepted
/// values are the four Zig `OptimizeMode` names (`Debug`, `ReleaseSafe`, `ReleaseFast`,
/// `ReleaseSmall`).
///
/// Defaults to `ReleaseFast` for optimized builds. If `DEBUG` is `true` (as cargo sets for the
/// `dev` profile), `Debug` mode is used. Otherwise, if `OPT_LEVEL` is `s` or `z`, `ReleaseSmall`
/// is used.
fn zig_optimize_mode() -> &'static str {
    if let Ok(override_mode) = env::var("LIBGHOSTTY_VT_SYS_OPTIMIZE") {
        return match override_mode.as_str() {
            "Debug" => "Debug",
            "ReleaseSafe" => "ReleaseSafe",
            "ReleaseFast" => "ReleaseFast",
            "ReleaseSmall" => "ReleaseSmall",
            other => panic!(
                "LIBGHOSTTY_VT_SYS_OPTIMIZE must be one of Debug, ReleaseSafe, ReleaseFast, ReleaseSmall (got '{other}')"
            ),
        };
    }

    if env::var("DEBUG").as_deref() == Ok("true") {
        return "Debug";
    }

    match env::var("OPT_LEVEL").as_deref() {
        Ok("s") | Ok("z") => "ReleaseSmall",
        _ => "ReleaseFast",
    }
}

/// ConMan patch: default Zig `-Dcpu` model for portable release builds.
///
/// `x86_64_v3` keeps Haswell-or-newer x86-64 compatibility, while
/// `baseline` keeps ARMv8-A compatibility across aarch64 hosts (including
/// Apple Silicon and Linux server CPUs). Targets outside these families return
/// `None` and keep Zig's native default.
fn default_zig_cpu_model(target: &str) -> Option<&'static str> {
    if target.starts_with("x86_64") {
        Some("x86_64_v3")
    } else if target.starts_with("aarch64") {
        Some("baseline")
    } else {
        None
    }
}

/// ConMan patch: decide the Zig `-Dcpu` model for a *portable* build.
///
/// `LIBGHOSTTY_VT_SYS_CPU` overrides the model for any target (empty value =
/// fall back to Zig's native default). x86-only `x86_64_v*` model names must
/// not leak to aarch64/other arches, hence the arch gate.
fn zig_cpu_model(target: &str) -> Option<String> {
    if let Ok(cpu) = env::var("LIBGHOSTTY_VT_SYS_CPU") {
        return (!cpu.is_empty()).then_some(cpu);
    }
    default_zig_cpu_model(target).map(str::to_owned)
}

/// Clone ghostty at the pinned commit into OUT_DIR/ghostty-src.
/// Reuses an existing clone if the commit matches.
fn fetch_ghostty(out_dir: &Path) -> PathBuf {
    let src_dir = out_dir.join("ghostty-src");
    let stamp = src_dir.join(".ghostty-commit");

    // Skip fetch if we already have the right commit.
    if stamp.exists()
        && let Ok(existing) = std::fs::read_to_string(&stamp)
        && existing.trim() == GHOSTTY_COMMIT
    {
        return src_dir;
    }

    // Clean and clone fresh.
    if src_dir.exists() {
        std::fs::remove_dir_all(&src_dir)
            .unwrap_or_else(|e| panic!("failed to remove {}: {e}", src_dir.display()));
    }

    eprintln!("Fetching ghostty {GHOSTTY_COMMIT} ...");

    let mut clone = Command::new("git");
    clone
        .arg("clone")
        .arg("--filter=blob:none")
        .arg("--no-checkout")
        .arg(GHOSTTY_REPO)
        .arg(&src_dir);
    run(clone, "git clone ghostty");

    let mut checkout = Command::new("git");
    checkout
        .arg("checkout")
        .arg(GHOSTTY_COMMIT)
        .current_dir(&src_dir);
    run(checkout, "git checkout ghostty commit");

    std::fs::write(&stamp, GHOSTTY_COMMIT).unwrap_or_else(|e| panic!("failed to write stamp: {e}"));

    src_dir
}

fn run(mut command: Command, context: &str) {
    let status = command
        .status()
        .unwrap_or_else(|error| panic!("failed to execute {context}: {error}"));
    assert!(status.success(), "{context} failed with status {status}");
}

fn zig_cache_failure(stderr: &str) -> bool {
    stderr.contains("failed to check cache")
        || stderr.contains("file_hash FileNotFound")
        || stderr.contains("unable to find named lazypath")
}

fn remove_stale_cache_path(path: &Path) {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return,
        Err(error) => {
            panic!(
                "failed to inspect stale Zig cache {}: {error}",
                path.display()
            );
        }
    };
    let result = if metadata.file_type().is_symlink() || !metadata.is_dir() {
        std::fs::remove_file(path)
    } else {
        std::fs::remove_dir_all(path)
    };
    if let Err(error) = result
        && error.kind() != std::io::ErrorKind::NotFound
    {
        panic!(
            "failed to remove stale Zig cache {}: {error}",
            path.display()
        );
    }
}

fn run_zig_build(mut build: Command, cache_dirs: &[&Path]) {
    let output = build
        .output()
        .unwrap_or_else(|error| panic!("failed to execute zig build: {error}"));
    if output.status.success() {
        let _ = std::io::stdout().write_all(&output.stdout);
        let _ = std::io::stderr().write_all(&output.stderr);
        return;
    }

    let stderr = String::from_utf8_lossy(&output.stderr);
    if zig_cache_failure(&stderr) {
        eprintln!(
            "libghostty-vt-sys: stale Zig cache detected; clearing {} cache and retrying",
            cache_dirs
                .first()
                .map(|path| path.display().to_string())
                .unwrap_or_else(|| "<unknown>".to_owned())
        );
        for dir in cache_dirs {
            remove_stale_cache_path(dir);
        }
        run(build, "zig build");
        return;
    }

    let _ = std::io::stdout().write_all(&output.stdout);
    let _ = std::io::stderr().write_all(&output.stderr);
    panic!("zig build failed with status {}", output.status);
}

/// Returns directories to search for the built library artifact.
/// On Windows, Zig may place the DLL in `bin/` and the import lib in `lib/`,
/// so both are included.
fn library_search_dirs(target: &str, install_prefix: &Path) -> Vec<PathBuf> {
    let mut dirs = vec![install_prefix.join("lib")];
    if target.contains("windows") {
        dirs.push(install_prefix.join("bin"));
    }
    dirs
}

fn zig_target(target: &str) -> String {
    let value = match target {
        "x86_64-unknown-linux-gnu" => "x86_64-linux-gnu",
        "x86_64-unknown-linux-musl" => "x86_64-linux-musl",
        "aarch64-unknown-linux-gnu" => "aarch64-linux-gnu",
        "aarch64-unknown-linux-musl" => "aarch64-linux-musl",
        "aarch64-apple-darwin" => "aarch64-macos-none",
        "x86_64-apple-darwin" => "x86_64-macos-none",
        "x86_64-pc-windows-gnu" => "x86_64-windows-gnu",
        "aarch64-pc-windows-gnullvm" => "aarch64-windows-gnu",
        "x86_64-pc-windows-msvc" => "x86_64-windows-msvc",
        "aarch64-pc-windows-msvc" => "aarch64-windows-msvc",
        "aarch64-linux-android" => "aarch64-linux-android",
        "x86_64-linux-android" => "x86_64-linux-android",
        other => panic!("unsupported Rust target for vendored build: {other}"),
    };
    value.to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_cache_root_isolates_zig_build_graphs_by_cargo_build() {
        let root = Path::new("/tmp/conman-zig-cache");
        let first = Path::new(
            "/workspace/target/debug/build/libghostty-vt-sys-aaaaaaaaaaaaaaaa/out",
        );
        let second = Path::new(
            "/workspace/target/debug/build/libghostty-vt-sys-bbbbbbbbbbbbbbbb/out",
        );

        let (first_local, first_global) = zig_cache_dirs(first, Some(root));
        let (second_local, second_global) = zig_cache_dirs(second, Some(root));

        assert_ne!(first_local, second_local);
        assert_ne!(first_global, second_global);
        assert_eq!(
            first_global,
            root.join("global")
                .join("libghostty-vt-sys-aaaaaaaaaaaaaaaa")
        );
        assert_eq!(
            first_local,
            root.join("local")
                .join("libghostty-vt-sys-aaaaaaaaaaaaaaaa")
        );
    }

    #[test]
    fn local_cache_identity_does_not_include_the_workspace_path() {
        let root = Path::new("/tmp/conman-zig-cache");
        let first = Path::new(
            "/Users/build/actions/target/debug/build/libghostty-vt-sys-aaaaaaaaaaaaaaaa/out",
        );
        let second = Path::new(
            "/home/build/actions/target/debug/build/libghostty-vt-sys-aaaaaaaaaaaaaaaa/out",
        );

        assert_eq!(
            zig_cache_dirs(first, Some(root)),
            zig_cache_dirs(second, Some(root))
        );
    }

    #[test]
    fn default_cpu_models_are_portable_per_architecture() {
        assert_eq!(
            default_zig_cpu_model("x86_64-unknown-linux-gnu"),
            Some("x86_64_v3")
        );
        assert_eq!(
            default_zig_cpu_model("x86_64-pc-windows-msvc"),
            Some("x86_64_v3")
        );
        assert_eq!(
            default_zig_cpu_model("aarch64-unknown-linux-gnu"),
            Some("baseline")
        );
        assert_eq!(
            default_zig_cpu_model("aarch64-unknown-linux-musl"),
            Some("baseline")
        );
        assert_eq!(
            default_zig_cpu_model("aarch64-apple-darwin"),
            Some("baseline")
        );
        assert_eq!(
            default_zig_cpu_model("aarch64-pc-windows-msvc"),
            Some("baseline")
        );
        assert_eq!(default_zig_cpu_model("riscv64gc-unknown-linux-gnu"), None);
    }

    #[test]
    fn zig_targets_cover_the_cross_compiled_release_platforms() {
        for (rust_target, expected) in [
            ("x86_64-unknown-linux-gnu", "x86_64-linux-gnu"),
            ("aarch64-unknown-linux-gnu", "aarch64-linux-gnu"),
            ("x86_64-unknown-linux-musl", "x86_64-linux-musl"),
            ("aarch64-unknown-linux-musl", "aarch64-linux-musl"),
            ("aarch64-apple-darwin", "aarch64-macos-none"),
            ("x86_64-pc-windows-msvc", "x86_64-windows-msvc"),
            ("aarch64-pc-windows-msvc", "aarch64-windows-msvc"),
        ] {
            assert_eq!(zig_target(rust_target), expected);
        }
    }

    #[test]
    fn zig_cache_failures_are_recoverable() {
        assert!(zig_cache_failure(
            "error: failed to check cache: 'dependencies.zig' file_hash FileNotFound"
        ));
        assert!(zig_cache_failure(
            "thread main panic: unable to find named lazypath 'tables.zig'"
        ));
        assert!(!zig_cache_failure("error: expected type 'u32', found 'u64'"));
    }

    #[test]
    fn cache_root_filters_empty_and_whitespace_values() {
        use std::ffi::OsString;

        assert_eq!(parse_cache_root(None), None);
        assert_eq!(parse_cache_root(Some(OsString::from(""))), None);
        assert_eq!(parse_cache_root(Some(OsString::from("   \t\n "))), None);

        let absolute = env::temp_dir().join("conman-zig-cache-test");
        assert_eq!(
            parse_cache_root(Some(absolute.as_os_str().to_os_string())),
            Some(absolute)
        );
    }

    #[test]
    #[should_panic(expected = "LIBGHOSTTY_VT_SYS_CACHE_ROOT must be an absolute path")]
    fn cache_root_rejects_relative_path() {
        let _ = parse_cache_root(Some(std::ffi::OsString::from("relative/zig-cache")));
    }

    #[test]
    fn remove_stale_cache_path_handles_missing_directories_and_symlinks() {
        let unique = format!(
            "conman-libghostty-cache-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let base = env::temp_dir().join(unique);
        let stale_dir = base.join("stale");
        std::fs::create_dir_all(stale_dir.join("nested")).unwrap();
        std::fs::write(stale_dir.join("nested/entry"), b"cached").unwrap();

        // Removes directory and tolerates a second removal (simulating concurrent race).
        remove_stale_cache_path(&stale_dir);
        assert!(!stale_dir.exists());
        remove_stale_cache_path(&stale_dir);

        // Removes a plain file cleanly.
        let stale_file = base.join("stale-file");
        std::fs::write(&stale_file, b"file").unwrap();
        remove_stale_cache_path(&stale_file);
        assert!(!stale_file.exists());

        #[cfg(unix)]
        {
            let target_dir = base.join("symlink-target");
            let sentinel = target_dir.join("keep.txt");
            std::fs::create_dir_all(&target_dir).unwrap();
            std::fs::write(&sentinel, b"keep").unwrap();
            let link_path = base.join("cache-link");
            std::os::unix::fs::symlink(&target_dir, &link_path).unwrap();

            // Removes the symlink itself without ENOTDIR and without deleting the target.
            remove_stale_cache_path(&link_path);
            assert!(std::fs::symlink_metadata(&link_path).is_err());
            assert!(sentinel.is_file());

            // Also handles broken symlinks cleanly.
            let broken_link = base.join("broken-link");
            std::os::unix::fs::symlink(base.join("does-not-exist"), &broken_link).unwrap();
            remove_stale_cache_path(&broken_link);
            assert!(std::fs::symlink_metadata(&broken_link).is_err());
        }

        let _ = std::fs::remove_dir_all(&base);
    }
}
