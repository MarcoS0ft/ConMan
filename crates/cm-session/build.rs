use std::env;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Pinned Ghostty vt-1.1.0 commit. Update this together with
/// `scripts/package/browser/stamp.py` when upgrading libghostty-vt.
const GHOSTTY_REPO: &str = "https://github.com/ghostty-org/ghostty.git";
const GHOSTTY_COMMIT: &str = "58deb5fb92503433c9da25047f9e7932b0ef1a2c";

fn main() {
    println!("cargo:rerun-if-env-changed=CARGO_FEATURE_ENGINE_LIBGHOSTTY");
    println!("cargo:rerun-if-env-changed=LIBGHOSTTY_VT_SYS_OPTIMIZE");
    println!("cargo:rerun-if-env-changed=LIBGHOSTTY_VT_SYS_CPU");
    println!("cargo:rerun-if-env-changed=GHOSTTY_SOURCE_DIR");
    println!("cargo:rerun-if-env-changed=GHOSTTY_ZIG_SYSTEM_DIR");
    println!("cargo:rerun-if-env-changed=LIBGHOSTTY_VT_SYS_CACHE_ROOT");
    println!("cargo:rerun-if-env-changed=TARGET");
    println!("cargo:rerun-if-env-changed=HOST");
    println!("cargo:rerun-if-env-changed=DEBUG");
    println!("cargo:rerun-if-env-changed=OPT_LEVEL");
    println!("cargo:rerun-if-changed=build.rs");

    // When `engine-libghostty` is disabled (e.g. `--no-default-features`),
    // stay completely Zig-free.
    if env::var_os("CARGO_FEATURE_ENGINE_LIBGHOSTTY").is_none() {
        return;
    }

    if env::var("DOCS_RS").is_ok() {
        return;
    }

    build_ghostty_vt();
}

/// Build Ghostty's `libghostty-vt` C ABI library from source via Zig 0.17.1.
fn build_ghostty_vt() {
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR must be set"));
    let target = env::var("TARGET").expect("TARGET must be set");
    let host = env::var("HOST").expect("HOST must be set");

    let ghostty_dir = match env::var("GHOSTTY_SOURCE_DIR") {
        Ok(dir) => {
            let path = PathBuf::from(dir);
            assert!(
                path.join("build.zig").exists(),
                "GHOSTTY_SOURCE_DIR does not contain build.zig: {}",
                path.display()
            );
            path
        }
        Err(_) => fetch_ghostty(&out_dir),
    };

    let install_prefix = out_dir.join("ghostty-install");
    let cache_root = parse_cache_root(env::var_os("LIBGHOSTTY_VT_SYS_CACHE_ROOT"));
    let cache_dirs = zig_cache_dirs(&out_dir, cache_root.as_deref());
    let optimize = zig_optimize_mode(&target);

    let mut build = Command::new("zig");
    build
        .arg("build")
        .arg("-Demit-lib-vt=true")
        .arg(format!("-Doptimize={optimize}"))
        .arg("-Demit-xcframework=false")
        .arg("-Dapp-runtime=none")
        .arg("--prefix")
        .arg(&install_prefix)
        .arg("--cache-dir")
        .arg(&cache_dirs.local)
        .env("ZIG_GLOBAL_CACHE_DIR", &cache_dirs.global)
        .env("ZIG_LOCAL_PKG_DIR", &cache_dirs.pkg)
        .current_dir(&ghostty_dir);

    // ConMan patch: build a *portable* libghostty-vt. By default the Zig
    // library is compiled for the `x86_64_v3` baseline (AVX2/BMI2/FMA — every
    // x86-64 CPU since ~2013/Haswell) or the generic ARMv8-A `baseline` on
    // aarch64 instead of the build host's native microarchitecture. Overridable
    // via `LIBGHOSTTY_VT_SYS_CPU` (any Zig CPU model: `native`, `baseline`,
    // `x86_64_v2`, `x86_64_v4`, ...).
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
        build.arg("--system").arg(&zig_system_dir);
    }

    // Only pass -Dtarget when cross-compiling. For native builds, let zig
    // auto-detect the host (matches how Ghostty's own CMakeLists.txt works).
    if target != host {
        let zig_target = zig_target(&target);
        build.arg(format!("-Dtarget={zig_target}"));
    }

    run_zig_build(
        build,
        &[
            cache_dirs.local.as_path(),
            cache_dirs.global.as_path(),
            cache_dirs.pkg.as_path(),
        ],
    );

    let lib_dir = install_prefix.join("lib");
    let include_dir = install_prefix.join("include");
    warn_unused_xcframework(&lib_dir);

    assert!(
        include_dir.join("ghostty").join("vt.h").exists(),
        "expected header at {}",
        include_dir.join("ghostty").join("vt.h").display()
    );

    if is_windows_target(&target) {
        // Keep ConMan's existing Windows DLL import-lib linkage & staging
        // contract: link against the DLL import library (`ghostty-vt.lib`) so
        // `conman`'s build script and release packagers stage `ghostty-vt.dll`
        // beside the executables.
        let search_dirs = windows_library_search_dirs(&install_prefix);
        let has_dll = install_prefix.join("bin").join("ghostty-vt.dll").is_file();
        let has_import_lib = has_matching_library(&search_dirs, is_windows_import_lib);
        assert!(
            has_dll && has_import_lib,
            "expected ghostty-vt.dll and Windows import library in {search_dirs:?}"
        );
        for dir in &search_dirs {
            println!("cargo:rustc-link-search=native={}", dir.display());
        }
        println!("cargo:rustc-link-lib=dylib=ghostty-vt");
    } else {
        // Isolate `libghostty-vt.a` in its own search directory so Apple `ld`
        // and `ld.lld` never accidentally pick up the sibling
        // `libghostty-vt.dylib` / `libghostty-vt.so` emitted alongside it.
        let static_archive = lib_dir.join("libghostty-vt.a");
        assert!(
            static_archive.is_file(),
            "expected static library at {}",
            static_archive.display()
        );
        let isolated_dir = stage_isolated_static_archive(&out_dir, &static_archive);
        println!("cargo:rustc-link-search=native={}", isolated_dir.display());
        println!("cargo:rustc-link-lib=static=ghostty-vt");
    }

    emit_include_metadata(&[include_dir]);
}

fn is_windows_target(target: &str) -> bool {
    target.contains("windows")
}

fn is_windows_import_lib(file_name: &str) -> bool {
    matches!(
        file_name,
        "ghostty-vt.lib" | "libghostty-vt.dll.lib" | "libghostty-vt.dll.a"
    )
}

fn has_matching_library(search_dirs: &[PathBuf], predicate: fn(&str) -> bool) -> bool {
    search_dirs.iter().any(|dir| {
        std::fs::read_dir(dir)
            .unwrap_or_else(|error| panic!("failed to read {}: {error}", dir.display()))
            .any(|entry| {
                let entry = entry.unwrap_or_else(|error| {
                    panic!("failed to read entry from {}: {error}", dir.display())
                });
                entry.file_name().to_str().is_some_and(predicate)
            })
    })
}

/// Copy `libghostty-vt.a` into a clean `OUT_DIR/static-lib/` directory with no
/// sibling shared libraries, preventing linkers (especially Apple `ld`) from
/// preferring `.dylib`/`.so` over the static archive.
fn stage_isolated_static_archive(out_dir: &Path, archive: &Path) -> PathBuf {
    let static_dir = out_dir.join("static-lib");
    if static_dir.exists() {
        std::fs::remove_dir_all(&static_dir).unwrap_or_else(|error| {
            panic!(
                "failed to clean isolated static library dir {}: {error}",
                static_dir.display()
            )
        });
    }
    std::fs::create_dir_all(&static_dir).unwrap_or_else(|error| {
        panic!(
            "failed to create isolated static library dir {}: {error}",
            static_dir.display()
        )
    });
    let dest = static_dir.join("libghostty-vt.a");
    std::fs::copy(archive, &dest).unwrap_or_else(|error| {
        panic!(
            "failed to copy {} to {}: {error}",
            archive.display(),
            dest.display()
        )
    });
    static_dir
}

fn warn_unused_xcframework(lib_dir: &Path) {
    let xcframework = lib_dir.join("ghostty-vt.xcframework");
    if xcframework.exists() {
        println!(
            "cargo:warning=unused libghostty-vt XCFramework emitted at {}; Cargo links the archive directly",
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

#[derive(Debug, PartialEq, Eq)]
struct ZigCacheDirs {
    local: PathBuf,
    global: PathBuf,
    /// Zig 0.17+ fetches project dependencies into `ZIG_LOCAL_PKG_DIR` (default
    /// `<cwd>/zig-pkg`). Relocating it keeps read-only `GHOSTTY_SOURCE_DIR`
    /// mounts (e.g. `:ro,z` containers) immutable and builder-neutral.
    pkg: PathBuf,
}

fn zig_cache_dirs(out_dir: &Path, cache_root: Option<&Path>) -> ZigCacheDirs {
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
            // Zig's global cache also contains compiled build graphs, and its
            // local package directory (`ZIG_LOCAL_PKG_DIR`) holds fetched
            // dependencies. Isolating all three by Cargo build identity keeps
            // concurrent/cross builds from stepping on each other and keeps
            // read-only Ghostty source checkouts untouched.
            ZigCacheDirs {
                local: root.join("local").join(build_identity),
                global: root.join("global").join(build_identity),
                pkg: root.join("pkg").join(build_identity),
            }
        }
        None => ZigCacheDirs {
            local: out_dir.join("zig-cache"),
            global: out_dir.join("zig-global-cache"),
            pkg: out_dir.join("zig-pkg"),
        },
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
/// `LIBGHOSTTY_VT_SYS_OPTIMIZE` overrides this (`Debug`, `ReleaseSafe`,
/// `ReleaseFast`, `ReleaseSmall`), except on `aarch64-pc-windows-msvc` where
/// Zig 0.17.1 requires `ReleaseSmall` (see `zig_optimize_mode_for_target`).
/// Defaults to `Debug` when `DEBUG=true`, `ReleaseSmall` for `OPT_LEVEL=s|z`,
/// and `ReleaseFast` otherwise.
fn zig_optimize_mode(target: &str) -> &'static str {
    let override_mode = env::var("LIBGHOSTTY_VT_SYS_OPTIMIZE").ok();
    let debug = env::var("DEBUG").ok();
    let opt_level = env::var("OPT_LEVEL").ok();
    zig_optimize_mode_for_target(
        target,
        override_mode.as_deref(),
        debug.as_deref(),
        opt_level.as_deref(),
    )
}

fn zig_optimize_mode_for_target(
    target: &str,
    override_mode: Option<&str>,
    debug: Option<&str>,
    opt_level: Option<&str>,
) -> &'static str {
    let mode = if let Some(override_mode) = override_mode {
        match override_mode {
            "Debug" => "Debug",
            "ReleaseSafe" => "ReleaseSafe",
            "ReleaseFast" => "ReleaseFast",
            "ReleaseSmall" => "ReleaseSmall",
            other => panic!(
                "LIBGHOSTTY_VT_SYS_OPTIMIZE must be one of Debug, ReleaseSafe, ReleaseFast, ReleaseSmall (got '{other}')"
            ),
        }
    } else if debug == Some("true") {
        "Debug"
    } else {
        match opt_level {
            Some("s") | Some("z") => "ReleaseSmall",
            _ => "ReleaseFast",
        }
    };

    // Zig 0.17.1 fails to compile static libs (`highway`, `ghostty-vt-static`)
    // for `aarch64-windows-msvc` whenever `std.options.allow_stack_tracing` is
    // true, because `lib/std/debug/SelfInfo/Windows.zig:668` casts `*anyopaque`
    // (align 1) to an AArch64 function pointer (align 4) without `@alignCast`.
    // `Debug`, `ReleaseSafe`, and `ReleaseFast` all keep `strip_debug_info = false`
    // (`allow_stack_tracing = true`), so any safety check (`highway`) or explicit
    // `@panic` (`ghostty-vt-static`) hits that error. Only `ReleaseSmall` sets
    // `strip_debug_info = true` (`allow_stack_tracing = false`), avoiding the bug
    // without modifying `.cargo/config.toml` (frozen by `stamp.py` to
    // `LIBGHOSTTY_VT_SYS_OPTIMIZE = "ReleaseSafe"`).
    if target == "aarch64-pc-windows-msvc" && mode != "ReleaseSmall" {
        return "ReleaseSmall";
    }

    mode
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

/// Clone Ghostty at the pinned commit into `OUT_DIR/ghostty-src`.
/// Reuses an existing clone if the commit matches.
fn fetch_ghostty(out_dir: &Path) -> PathBuf {
    let src_dir = out_dir.join("ghostty-src");
    let stamp = src_dir.join(".ghostty-commit");

    if stamp.exists()
        && let Ok(existing) = std::fs::read_to_string(&stamp)
        && existing.trim() == GHOSTTY_COMMIT
    {
        return src_dir;
    }

    if src_dir.exists() {
        std::fs::remove_dir_all(&src_dir)
            .unwrap_or_else(|error| panic!("failed to remove {}: {error}", src_dir.display()));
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

    std::fs::write(&stamp, GHOSTTY_COMMIT)
        .unwrap_or_else(|error| panic!("failed to write stamp: {error}"));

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
            "cm-session: stale Zig cache detected; clearing {} cache and retrying",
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

/// On Windows, Zig installs the import library into `lib/` and the DLL into
/// `bin/`, so both directories are placed on the native link search path.
fn windows_library_search_dirs(install_prefix: &Path) -> Vec<PathBuf> {
    vec![install_prefix.join("lib"), install_prefix.join("bin")]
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
        other => panic!("unsupported Rust target for libghostty-vt build: {other}"),
    };
    value.to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_cache_root_isolates_zig_build_graphs_by_cargo_build() {
        let root = Path::new("/tmp/conman-zig-cache");
        let first = Path::new("/workspace/target/debug/build/cm-session-aaaaaaaaaaaaaaaa/out");
        let second = Path::new("/workspace/target/debug/build/cm-session-bbbbbbbbbbbbbbbb/out");

        let first_dirs = zig_cache_dirs(first, Some(root));
        let second_dirs = zig_cache_dirs(second, Some(root));

        assert_ne!(first_dirs.local, second_dirs.local);
        assert_ne!(first_dirs.global, second_dirs.global);
        assert_ne!(first_dirs.pkg, second_dirs.pkg);
        assert_eq!(
            first_dirs.global,
            root.join("global").join("cm-session-aaaaaaaaaaaaaaaa")
        );
        assert_eq!(
            first_dirs.local,
            root.join("local").join("cm-session-aaaaaaaaaaaaaaaa")
        );
        assert_eq!(
            first_dirs.pkg,
            root.join("pkg").join("cm-session-aaaaaaaaaaaaaaaa")
        );
    }

    #[test]
    fn default_cache_dirs_relocate_zig_pkg_out_of_source_tree() {
        let out_dir = Path::new("/workspace/target/debug/build/cm-session-aaaaaaaaaaaaaaaa/out");
        let dirs = zig_cache_dirs(out_dir, None);
        assert_eq!(dirs.local, out_dir.join("zig-cache"));
        assert_eq!(dirs.global, out_dir.join("zig-global-cache"));
        assert_eq!(dirs.pkg, out_dir.join("zig-pkg"));
    }

    #[test]
    fn local_cache_identity_does_not_include_the_workspace_path() {
        let root = Path::new("/tmp/conman-zig-cache");
        let first =
            Path::new("/Users/build/actions/target/debug/build/cm-session-aaaaaaaaaaaaaaaa/out");
        let second =
            Path::new("/home/build/actions/target/debug/build/cm-session-aaaaaaaaaaaaaaaa/out");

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
    fn zig_optimize_mode_uses_release_small_on_aarch64_windows_msvc() {
        // Workaround for Zig 0.17.1 lib/std/debug/SelfInfo/Windows.zig:668.
        for override_mode in [
            None,
            Some("Debug"),
            Some("ReleaseSafe"),
            Some("ReleaseFast"),
            Some("ReleaseSmall"),
        ] {
            assert_eq!(
                zig_optimize_mode_for_target(
                    "aarch64-pc-windows-msvc",
                    override_mode,
                    Some("true"),
                    Some("3")
                ),
                "ReleaseSmall"
            );
        }

        // Other targets preserve the configured optimize mode unchanged.
        assert_eq!(
            zig_optimize_mode_for_target("x86_64-pc-windows-msvc", Some("ReleaseSafe"), None, None),
            "ReleaseSafe"
        );
        assert_eq!(
            zig_optimize_mode_for_target(
                "x86_64-unknown-linux-gnu",
                Some("ReleaseSafe"),
                None,
                None
            ),
            "ReleaseSafe"
        );
        assert_eq!(
            zig_optimize_mode_for_target(
                "aarch64-pc-windows-gnullvm",
                Some("ReleaseSafe"),
                None,
                None
            ),
            "ReleaseSafe"
        );
        assert_eq!(
            zig_optimize_mode_for_target("aarch64-apple-darwin", None, Some("true"), None),
            "Debug"
        );
        assert_eq!(
            zig_optimize_mode_for_target(
                "x86_64-unknown-linux-gnu",
                None,
                Some("false"),
                Some("3")
            ),
            "ReleaseFast"
        );
        assert_eq!(
            zig_optimize_mode_for_target(
                "x86_64-unknown-linux-gnu",
                None,
                Some("false"),
                Some("z")
            ),
            "ReleaseSmall"
        );
    }

    #[test]
    #[should_panic(expected = "LIBGHOSTTY_VT_SYS_OPTIMIZE must be one of")]
    fn zig_optimize_mode_rejects_invalid_override_even_on_aarch64_windows_msvc() {
        let _ = zig_optimize_mode_for_target("aarch64-pc-windows-msvc", Some("Fast"), None, None);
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
        assert!(!zig_cache_failure(
            "error: expected type 'u32', found 'u64'"
        ));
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
    fn stage_isolated_static_archive_contains_only_static_lib() {
        let unique = format!(
            "conman-libghostty-static-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let base = env::temp_dir().join(unique);
        let install_lib = base.join("ghostty-install/lib");
        std::fs::create_dir_all(&install_lib).unwrap();
        let archive = install_lib.join("libghostty-vt.a");
        std::fs::write(&archive, b"archive-bytes").unwrap();
        std::fs::write(install_lib.join("libghostty-vt.dylib"), b"dylib").unwrap();

        // Pre-populate stale shared library in static-lib to verify cleanup.
        let stale_dir = base.join("static-lib");
        std::fs::create_dir_all(&stale_dir).unwrap();
        std::fs::write(stale_dir.join("libghostty-vt.dylib"), b"stale").unwrap();

        let isolated = stage_isolated_static_archive(&base, &archive);
        let entries: Vec<String> = std::fs::read_dir(&isolated)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec!["libghostty-vt.a".to_owned()]);
        assert_eq!(
            std::fs::read(isolated.join("libghostty-vt.a")).unwrap(),
            b"archive-bytes"
        );

        let _ = std::fs::remove_dir_all(&base);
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
