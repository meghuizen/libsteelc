//! Single entry point for build/test/CI: `cargo xtask <cmd>`. Local == CI.
//! Deliberately dependency-free so the orchestrator itself builds in seconds.
use std::env;
use std::process::{exit, Command};

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let cmd = args.first().map(String::as_str).unwrap_or("help");
    let rest = &args[1..];
    let code = match cmd {
        "check" => check(),
        "test" => test(rest),
        "abi-check" => abi_check(),
        "dist" => dist(rest),
        "smoke" => todo_stage(
            "smoke: busybox/zlib/sqlite + TLS (OpenSSL, rustls, X25519+ML-KEM) (phase 2+)",
        ),
        "bench" => bench(rest),
        "fuzz" => todo_stage(
            "fuzz: cargo +nightly fuzz run <target> -- -max_total_time=<budget> (see fuzz/)",
        ),
        "libc-test" => libc_test(rest),
        "ci" => ci(rest),
        _ => {
            help();
            2
        }
    };
    exit(code);
}

fn help() {
    eprintln!(
        "cargo xtask <check|test [--fast]|abi-check|dist|smoke|bench|fuzz|libc-test|ci [--quick|--full]>"
    );
    eprintln!("Tiers: check = seconds (save), test --fast = <1 min (commit), ci --quick = PR, ci --full = nightly.");
}

fn run(desc: &str, mut c: Command) -> i32 {
    eprintln!("== {desc}");
    match c.status() {
        Ok(s) if s.success() => 0,
        Ok(s) => s.code().unwrap_or(1),
        Err(e) => {
            eprintln!("xtask: failed to start: {e}");
            1
        }
    }
}

/// Tier 1: the cheapest checks. TODO: affected-only via git diff -> crate map.
fn check() -> i32 {
    let mut code = run("fmt", {
        let mut c = Command::new("cargo");
        c.args(["fmt", "--all", "--check"]);
        c
    });
    if code == 0 {
        code = run("clippy", {
            let mut c = Command::new("cargo");
            c.args([
                "clippy",
                "--workspace",
                "--all-targets",
                "--",
                "-D",
                "warnings",
            ]);
            c
        });
    }
    code
}

/// Tier 2 (--fast, host arch) or full (all tiers via qemu-user runners).
fn test(rest: &[String]) -> i32 {
    let fast = rest.iter().any(|a| a == "--fast");
    let mut code = run("unit (host)", {
        let mut c = Command::new("cargo");
        c.args(["test", "--workspace"]);
        c
    });
    if code == 0 && !fast {
        // Multi-arch matrix: same tests, different runner (qemu-user, see
        // .cargo/config.toml). The host run above already covers glibc
        // (x86-64-gnu); the musl targets below run against real musl.
        // Crates with arch-specific code or concurrency join the matrix.
        for target in ["aarch64-unknown-linux-musl", "riscv64gc-unknown-linux-musl"] {
            eprintln!("== sys+alloc+simdstr+rt+thread on {target} via qemu-user");
            let mut c = Command::new("cargo");
            c.args([
                "test",
                "-p",
                "steelc-sys",
                "-p",
                "steelc-alloc",
                "-p",
                "steelc-simdstr",
                "-p",
                "steelc-rt",
                "-p",
                "steelc-thread",
                "-p",
                "steelc-stdio",
                "--target",
                target,
            ]);
            code = run(target, c);
            if code != 0 {
                break;
            }
        }
        eprintln!("(libc-test + glibc subset need the dist sysroot: see tests/, phase 1)");
    }
    code
}

/// malloc benchmarks (release build): print, --record or --check the
/// instruction baseline (bench/insn-baseline-<arch>.txt). Pass --target
/// <triple> to bench against musl under qemu (wall time only there).
fn bench(rest: &[String]) -> i32 {
    let mut c = Command::new("cargo");
    let pkg = if rest.iter().any(|a| a == "--strto") {
        "steelc-strtobench"
    } else if rest.iter().any(|a| a == "--regex") {
        "steelc-regexbench"
    } else {
        "steelc-mallocbench"
    };
    c.args(["run", "--release", "-p", pkg]);
    if let Some(i) = rest.iter().position(|a| a == "--target") {
        if let Some(t) = rest.get(i + 1) {
            c.args(["--target", t]);
        }
    }
    c.arg("--");
    c.args(rest.iter().filter(|a| *a == "--record" || *a == "--check"));
    run("mallocbench (release)", c)
}

/// Build the distributable artifacts: the standalone staticlib (interim
/// steelc_-prefixed surface) plus the C header under dist/<triple>/, and on
/// a host build compile + run the C ABI smoke test against it.
/// TODO phase 1: libc.a/libc.so/crt + full sysroot via build-std; libc-test.
fn dist(rest: &[String]) -> i32 {
    let target = rest
        .iter()
        .position(|a| a == "--target")
        .and_then(|i| rest.get(i + 1))
        .cloned();
    let mut c = Command::new("cargo");
    c.args([
        "rustc",
        "-p",
        "steelc-cabi",
        "--release",
        "--crate-type",
        "staticlib",
        "--features",
        "freestanding",
    ]);
    if let Some(t) = &target {
        c.args(["--target", t]);
    }
    // The staticlib must never unwind into C; abort panics outright.
    c.args(["--", "-Cpanic=abort"]);
    let code = run("staticlib (release, freestanding)", c);
    if code != 0 {
        return code;
    }

    let triple = target.clone().unwrap_or_else(host_triple);
    let built = match &target {
        Some(t) => format!("target/{t}/release/libsteelc_cabi.a"),
        None => "target/release/libsteelc_cabi.a".into(),
    };
    let lib_dir = format!("dist/{triple}/lib");
    let inc_dir = format!("dist/{triple}/include-hosted");
    for d in [&lib_dir, &inc_dir] {
        if let Err(e) = std::fs::create_dir_all(d) {
            eprintln!("dist: mkdir {d}: {e}");
            return 1;
        }
    }
    let lib = format!("{lib_dir}/libsteelc.a");
    if let Err(e) = std::fs::copy(&built, &lib) {
        eprintln!("dist: copy {built} -> {lib}: {e}");
        return 1;
    }
    if let Err(e) = std::fs::copy("cabi/include/steelc.h", format!("{inc_dir}/steelc.h")) {
        eprintln!("dist: copy header: {e}");
        return 1;
    }
    eprintln!("dist: {lib} + {inc_dir}/steelc.h");

    if target.is_some() {
        eprintln!("dist: cross target — C smoke test skipped (TODO phase 1: cross cc + qemu)");
        return 0;
    }
    // C ABI smoke: a real C compiler links a real C program against the
    // artifact and runs it. This is the host gate for the exported surface.
    let exe = "target/steelc_smoke";
    let mut cc = Command::new("cc");
    cc.args([
        "tests/smoke/steelc_smoke.c",
        &format!("-I{inc_dir}"),
        &lib,
        "-o",
        exe,
    ]);
    let code = run("cc smoke (link against dist staticlib)", cc);
    if code != 0 {
        return code;
    }
    let code = run("steelc_smoke (run)", Command::new(exe));
    if code != 0 {
        return code;
    }
    // Freestanding boot: no host libc at all — our _start, TCB, init
    // arrays, allocator and exit path carry the whole program. Built
    // twice: static non-PIE, and static-PIE to exercise the self-reloc
    // and RELRO-seal paths.
    for (label, link_flag, boot) in [
        (
            "boot (freestanding, -nostdlib, -static)",
            "-static",
            "target/steelc_boot",
        ),
        (
            "boot-pie (freestanding, -nostdlib, -static-pie)",
            "-static-pie",
            "target/steelc_boot_pie",
        ),
    ] {
        let mut cc = Command::new("cc");
        cc.args([
            link_flag,
            "-nostdlib",
            "-fPIE",
            "tests/smoke/boot.c",
            &format!("-I{inc_dir}"),
            &lib,
            "-o",
            boot,
        ]);
        let code = run(&format!("cc {label}"), cc);
        if code != 0 {
            return code;
        }
        eprintln!("== {boot} (run; expect exit 42)");
        match Command::new(boot).status() {
            Ok(s) if s.code() == Some(42) => {}
            Ok(s) => {
                eprintln!("boot test: wrong status {s:?}");
                return 1;
            }
            Err(e) => {
                eprintln!("boot test: failed to start: {e}");
                return 1;
            }
        }
    }

    // Take-charge artifact: the REAL musl symbol names (libc.a). Built
    // separately so the hosted smoke artifact never carries colliding
    // names, then proven by a freestanding smoke that uses malloc/printf/
    // pthread_create/regcomp/__errno_location under their real names.
    let mut c = Command::new("cargo");
    c.args([
        "rustc",
        "-p",
        "steelc-cabi",
        "--release",
        "--crate-type",
        "staticlib",
        "--features",
        "take-charge",
        "--target-dir",
        "target/take-charge",
        "--",
        "-Cpanic=abort",
    ]);
    let code = run("staticlib (release, take-charge)", c);
    if code != 0 {
        return code;
    }
    let libc_a = format!("{lib_dir}/libc.a");
    if let Err(e) = std::fs::copy("target/take-charge/release/libsteelc_cabi.a", &libc_a) {
        eprintln!("dist: copy libc.a: {e}");
        return 1;
    }
    eprintln!("dist: {libc_a}");
    let code = sysroot(&triple);
    if code != 0 {
        return code;
    }
    let tc = "target/steelc_takecharge";
    let mut cc = Command::new("cc");
    cc.args([
        "-static",
        "-nostdlib",
        "-fPIE",
        "tests/smoke/takecharge.c",
        &libc_a,
        "-o",
        tc,
    ]);
    let code = run("cc takecharge (real symbol names, -nostdlib, -static)", cc);
    if code != 0 {
        return code;
    }
    eprintln!("== {tc} (run; expect exit 42)");
    match Command::new(tc).status() {
        Ok(s) if s.code() == Some(42) => {}
        Ok(s) => {
            eprintln!("takecharge test: wrong status {s:?}");
            return 1;
        }
        Err(e) => {
            eprintln!("takecharge test: failed to start: {e}");
            return 1;
        }
    }
    0
}

/// The host target triple, from `rustc -vV`.
fn host_triple() -> String {
    let out = Command::new("rustc")
        .arg("-vV")
        .output()
        .expect("rustc -vV");
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .find_map(|l| l.strip_prefix("host: ").map(str::to_string))
        .expect("host triple in rustc -vV")
}

fn abi_check() -> i32 {
    eprintln!("== abi-check: diff symbols+layouts against headers/musl (scripts/fetch-musl.sh)");
    eprintln!("TODO phase 1: verify::symbol_coverage + layout diff; fails on any deviation.");
    0
}

fn todo_stage(msg: &str) -> i32 {
    eprintln!("TODO {msg}");
    0
}

type Stage = (&'static str, fn() -> i32);

/// Release-blocking order, cheapest first (fail fast).
fn ci(rest: &[String]) -> i32 {
    let full = rest.iter().any(|a| a == "--full");
    let stages: &[Stage] = &[("check", check as fn() -> i32), ("abi-check", abi_check)];
    for (name, f) in stages {
        let c = f();
        if c != 0 {
            eprintln!("ci: stage {name} failed");
            return c;
        }
    }
    let fast_args = ["--fast".to_string()];
    let c = test(if full { &[] } else { &fast_args });
    if c != 0 {
        return c;
    }
    // Host dist + C ABI smoke: the exported surface linked and exercised by
    // a real C compiler.
    let c = dist(&[]);
    if c != 0 {
        eprintln!("ci: stage dist failed");
        return c;
    }
    // libc-test subset against the take-charge libc.a (upstream suite is
    // fetched out-of-band; a checkout without it skips with a notice).
    if std::path::Path::new("tests/libc-test/upstream/src/common/test.h").is_file() {
        let c = libc_test(&[]);
        if c != 0 {
            eprintln!("ci: stage libc-test failed");
            return c;
        }
    } else {
        eprintln!("(libc-test skipped: run scripts/fetch-libc-test.sh to enable)");
    }
    eprintln!("(hardening/smoke/bench/fuzz stages follow the phasing; see docs/)");
    0
}

/// musl arch name for a target triple.
fn musl_arch(triple: &str) -> &'static str {
    if triple.starts_with("x86_64") {
        "x86_64"
    } else if triple.starts_with("aarch64") {
        "aarch64"
    } else if triple.starts_with("riscv64") {
        "riscv64"
    } else {
        panic!("unknown arch in triple {triple}");
    }
}

/// Build the take-charge sysroot headers: dist/<triple>/include from the
/// pinned musl reference (headers/musl, scripts/fetch-musl.sh). This is
/// musl's own install recipe: include/* + arch/generic/bits + arch/<a>/bits,
/// then the two generated headers (bits/alltypes.h via mkalltypes.sed,
/// bits/syscall.h from syscall.h.in). The headers ARE the frozen ABI; we
/// ship musl's, we never fork them.
fn sysroot(triple: &str) -> i32 {
    let musl = "headers/musl";
    if !std::path::Path::new(musl).join("include").is_dir() {
        eprintln!("sysroot: {musl} missing; run scripts/fetch-musl.sh");
        return 1;
    }
    let arch = musl_arch(triple);
    let inc = format!("dist/{triple}/include");
    let bits = format!("{inc}/bits");
    std::fs::create_dir_all(&bits).expect("mkdir include/bits");

    let cp = |from: String, to: &str| -> i32 {
        let mut c = Command::new("cp");
        c.args(["-r", &from, to]);
        match c.status() {
            Ok(s) if s.success() => 0,
            _ => {
                eprintln!("sysroot: cp {from} failed");
                1
            }
        }
    };
    // Trailing /. copies directory CONTENTS (generic bits, then the arch's
    // bits over them — musl's precedence).
    for (from, to) in [
        (format!("{musl}/include/."), inc.as_str()),
        (format!("{musl}/arch/generic/bits/."), bits.as_str()),
        (format!("{musl}/arch/{arch}/bits/."), bits.as_str()),
    ] {
        let code = cp(from, to);
        if code != 0 {
            return code;
        }
    }
    // bits/alltypes.h (types per arch) and bits/syscall.h (SYS_ aliases).
    let gen = |out: &str, script: &str| -> i32 {
        let mut c = Command::new("sh");
        c.args(["-c", script]);
        match c.status() {
            Ok(s) if s.success() => 0,
            _ => {
                eprintln!("sysroot: generating {out} failed");
                1
            }
        }
    };
    let code = gen(
        "bits/alltypes.h",
        &format!(
            "sed -f {musl}/tools/mkalltypes.sed \
             {musl}/arch/{arch}/bits/alltypes.h.in \
             {musl}/include/alltypes.h.in > {bits}/alltypes.h"
        ),
    );
    if code != 0 {
        return code;
    }
    let code = gen(
        "bits/syscall.h",
        &format!(
            "cp {musl}/arch/{arch}/bits/syscall.h.in {bits}/syscall.h && \
             sed -n -e s/__NR_/SYS_/p < {musl}/arch/{arch}/bits/syscall.h.in >> {bits}/syscall.h"
        ),
    );
    if code != 0 {
        return code;
    }
    // The .h.in inputs are not headers; don't ship them.
    let _ = std::fs::remove_file(format!("{inc}/alltypes.h.in"));
    eprintln!("dist: {inc} (musl headers, arch {arch})");
    0
}

/// The libc-test functional subset that must pass against the take-charge
/// libc.a. Grows with the implemented surface; a test added here never
/// leaves (ratchet). 100%-of-suite is the phase 1 gate (tests/libc-test).
// strtod_simple is excluded until libm lands (it generates inputs with
// sin()); strtod/strtof cover the conversions themselves.
const LIBC_TEST_SUBSET: &[&str] = &[
    "string_memcpy",
    "string_memset",
    "strtol",
    "strtod",
    "strtof",
    "snprintf",
    "sscanf",
    "ungetc",
];

/// Build and run the libc-test subset against dist/<host>/lib/libc.a and
/// the dist sysroot headers. Run `cargo xtask dist` first.
fn libc_test(_rest: &[String]) -> i32 {
    let triple = host_triple();
    let lib = format!("dist/{triple}/lib/libc.a");
    let inc = format!("dist/{triple}/include");
    if !std::path::Path::new(&lib).is_file() || !std::path::Path::new(&inc).is_dir() {
        eprintln!("libc-test: {lib} or {inc} missing; run `cargo xtask dist` first");
        return 1;
    }
    let up = "tests/libc-test/upstream";
    if !std::path::Path::new(up).join("src/common/test.h").is_file() {
        eprintln!("libc-test: {up} missing; run scripts/fetch-libc-test.sh");
        return 1;
    }
    std::fs::create_dir_all("target/libc-test").expect("mkdir");
    let mut failed = 0;
    for name in LIBC_TEST_SUBSET {
        let bin = format!("target/libc-test/{name}");
        let mut cc = Command::new("cc");
        cc.args([
            "-std=c99",
            "-D_POSIX_C_SOURCE=200809L",
            "-ffreestanding",
            "-fno-builtin",
            "-static",
            "-nostdinc",
            "-nostdlib",
            "-fPIE",
            "-w",
            &format!("-I{inc}"),
            &format!("-I{up}/src/common"),
            &format!("{up}/src/functional/{name}.c"),
            &format!("{up}/src/common/print.c"),
            &format!("{up}/src/common/rand.c"),
            &lib,
            "-o",
            &bin,
        ]);
        let built = matches!(cc.status(), Ok(s) if s.success());
        if !built {
            eprintln!("libc-test: {name}: BUILD FAILED");
            failed += 1;
            continue;
        }
        match Command::new(&bin).status() {
            Ok(s) if s.code() == Some(0) => eprintln!("libc-test: {name}: ok"),
            Ok(s) => {
                eprintln!("libc-test: {name}: FAILED ({s:?})");
                failed += 1;
            }
            Err(e) => {
                eprintln!("libc-test: {name}: failed to start: {e}");
                failed += 1;
            }
        }
    }
    if failed != 0 {
        eprintln!("libc-test: {failed}/{} failed", LIBC_TEST_SUBSET.len());
        return 1;
    }
    eprintln!(
        "libc-test: {}/{} ok",
        LIBC_TEST_SUBSET.len(),
        LIBC_TEST_SUBSET.len()
    );
    0
}
