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
        "gen-abi" => gen_abi(),
        "dist" => dist(rest),
        "smoke" => smoke(),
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
        "cargo xtask <check|test [--fast]|abi-check|gen-abi|dist|smoke|bench|fuzz|libc-test|ci [--quick|--full]>"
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
/// Lesson-enforcement lint: a crate that defines real-named mem*/str*
/// symbols must carry #![no_builtins], or LLVM may lower a loop inside
/// them back into the very libcall being defined (observed: memset's
/// byte tail became a jmp to memset — infinite self-recursion in the
/// take-charge build). Cheap and textual on purpose: runs on every
/// `cargo xtask check`.
fn check_no_builtins() -> i32 {
    // Crates that define or will define libcall-named symbols. math is
    // libm itself: LLVM loop/idiom rewrites there become self-calls.
    let roots = ["simdstr/src/lib.rs", "cabi/src/lib.rs", "math/src/lib.rs"];
    let mut bad = Vec::new();
    for r in roots {
        match std::fs::read_to_string(r) {
            Ok(s) if s.contains("#![no_builtins]") => {}
            _ => bad.push(r),
        }
    }
    if bad.is_empty() {
        return 0;
    }
    for r in bad {
        eprintln!("check: {r} defines libcall symbols but lacks #![no_builtins] (see CLAUDE.md)");
    }
    1
}

fn check() -> i32 {
    let code = check_no_builtins();
    if code != 0 {
        return code;
    }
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
    if rest.iter().any(|a| a == "--libc") {
        return bench_libc();
    }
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

/// Cross-libc micro-benchmark: builds tests/bench/libcbench.c once per
/// available libc (steelc take-charge, host glibc, musl via musl-gcc when
/// installed, relibc when vendor/relibc/sysroot exists) with identical
/// flags (-O2 -fno-builtin -static) and prints a per-benchmark table of
/// ns/op. Performance claims cite this output (CLAUDE.md rule).
fn bench_libc() -> i32 {
    let triple = host_triple();
    let steelc_lib = format!("dist/{triple}/lib/libc.a");
    let steelc_inc = format!("dist/{triple}/include");
    if !std::path::Path::new(&steelc_lib).is_file() {
        eprintln!("bench: {steelc_lib} missing; run `cargo xtask dist` first");
        return 1;
    }
    let out = "target/libcbench";
    std::fs::create_dir_all(out).expect("mkdir");
    let src = "tests/bench/libcbench.c";
    let common = [
        "-std=c99",
        "-D_POSIX_C_SOURCE=200809L",
        "-O2",
        "-fno-builtin",
        "-w",
    ];

    // (name, built binary path) for every libc that built successfully.
    let mut bins: Vec<(String, String)> = Vec::new();

    // steelc: our sysroot headers + take-charge libc.a.
    {
        let obj = format!("{out}/bench-steelc.o");
        let bin = format!("{out}/bench-steelc");
        let mut c = Command::new("cc");
        c.args(common)
            .args(["-nostdinc", "-ffreestanding", "-DSTEELC_BENCH_ARC4=1"])
            .arg(format!("-I{steelc_inc}"))
            .args(["-c", src, "-o", &obj]);
        let mut l = Command::new("cc");
        l.args(["-static", "-nostdlib", "-fPIE"])
            .arg(&obj)
            .arg(&steelc_lib)
            .args(["-o", &bin]);
        if matches!(c.status(), Ok(s) if s.success()) && matches!(l.status(), Ok(s) if s.success())
        {
            bins.push(("steelc".into(), bin));
        } else {
            eprintln!("bench: steelc build failed");
            return 1;
        }
    }

    // Host glibc, same flags, -static.
    {
        let bin = format!("{out}/bench-glibc");
        let mut c = Command::new("cc");
        // glibc exports arc4random since 2.36; the bench declares its own
        // prototypes behind the define (-std=c99 hides the header ones).
        c.args(common)
            .args(["-DSTEELC_BENCH_ARC4=1", "-static", src, "-lm", "-o", &bin]);
        if matches!(c.status(), Ok(s) if s.success()) {
            bins.push(("glibc".into(), bin));
        } else {
            eprintln!("bench: glibc build failed (skipping)");
        }
    }

    // musl: vendored build (scripts/fetch-musl.sh) or a musl-gcc on PATH.
    {
        let bin = format!("{out}/bench-musl");
        let vendored = "vendor/musl-install/bin/musl-gcc";
        let gcc = if std::path::Path::new(vendored).is_file() {
            vendored
        } else {
            "musl-gcc"
        };
        let mut c = Command::new(gcc);
        c.args(common).args(["-static", src, "-lm", "-o", &bin]);
        if matches!(c.status(), Ok(s) if s.success()) {
            bins.push(("musl".into(), bin));
        }
    }

    // relibc: vendor sysroot (scripts/fetch-rust-libcs.sh + make all).
    {
        let sysroot = "vendor/relibc/sysroot".to_string();
        let rl_lib = format!("{sysroot}/lib/libc.a");
        let rl_inc = "vendor/relibc/target/x86_64-unknown-linux-gnu/include".to_string();
        let crt0 = format!("{sysroot}/lib/crt0.o");
        if std::path::Path::new(&rl_lib).is_file() {
            let obj = format!("{out}/bench-relibc.o");
            let bin = format!("{out}/bench-relibc");
            let mut c = Command::new("cc");
            c.args(common)
                .args(["-nostdinc", "-ffreestanding"])
                .arg(format!("-I{rl_inc}"))
                .args(["-c", src, "-o", &obj]);
            let mut l = Command::new("cc");
            l.args(["-static", "-nostdlib", "-fPIE"]);
            if std::path::Path::new(&crt0).is_file() {
                l.arg(&crt0);
                for extra in ["crti.o", "crtn.o"] {
                    let p = format!("{sysroot}/lib/{extra}");
                    if std::path::Path::new(&p).is_file() {
                        l.arg(p);
                    }
                }
            }
            l.arg(&obj).arg(&rl_lib);
            let rl_m = format!("{sysroot}/lib/libm.a");
            if std::path::Path::new(&rl_m).is_file() {
                l.arg(&rl_m);
            }
            l.args(["-o", &bin]);
            if matches!(c.status(), Ok(s) if s.success())
                && matches!(l.status(), Ok(s) if s.success())
            {
                bins.push(("relibc".into(), bin));
            } else {
                eprintln!("bench: relibc present but build failed (skipping)");
            }
        }
    }

    // Run each and collect impl,bench,size,ns rows.
    let mut rows: Vec<(String, String, String, String)> = Vec::new();
    for (name, bin) in &bins {
        let outp = Command::new(bin).arg(name).output();
        match outp {
            Ok(o) if o.status.success() => {
                for line in String::from_utf8_lossy(&o.stdout).lines() {
                    let f: Vec<&str> = line.trim().split(',').collect();
                    if f.len() == 4 {
                        rows.push((f[0].into(), f[1].into(), f[2].into(), f[3].into()));
                    }
                }
            }
            _ => eprintln!("bench: running {name} failed (skipping its rows)"),
        }
    }
    if rows.is_empty() {
        eprintln!("bench: no results");
        return 1;
    }

    // Pivot: benchmarks as rows, implementations as columns.
    let impls: Vec<String> = bins.iter().map(|(n, _)| n.clone()).collect();
    let mut keys: Vec<(String, String)> = Vec::new();
    for (_, b, s, _) in &rows {
        let k = (b.clone(), s.clone());
        if !keys.contains(&k) {
            keys.push(k);
        }
    }
    print!("{:<16} {:>8}", "bench (ns/op)", "size");
    for i in &impls {
        print!(" {i:>10}");
    }
    println!();
    for (b, s) in &keys {
        print!("{b:<16} {s:>8}");
        for i in &impls {
            let v = rows
                .iter()
                .find(|(ri, rb, rs, _)| ri == i && rb == b && rs == s)
                .map(|(_, _, _, v)| v.as_str())
                .unwrap_or("-");
            print!(" {v:>10}");
        }
        println!();
    }
    0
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

/// The checked-in authoritative symbol list for an arch (from `gen-abi`).
fn musl_symbols_path(arch: &str) -> String {
    format!("abi/musl-symbols/{arch}.txt")
}

/// Parse a gen-abi symbol list: `<nm type> <name>` per line, '#' comments.
fn read_symbol_list(path: &str) -> Option<Vec<(char, String)>> {
    let text = std::fs::read_to_string(path).ok()?;
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut it = line.split_whitespace();
        let ty = it.next()?.chars().next()?;
        let name = it.next()?.to_string();
        out.push((ty, name));
    }
    Some(out)
}

/// Our take-charge export set: defined global symbols of dist's libc.a.
fn libc_a_exports(triple: &str) -> Option<std::collections::BTreeSet<String>> {
    let lib = format!("dist/{triple}/lib/libc.a");
    if !std::path::Path::new(&lib).is_file() {
        return None;
    }
    let out = Command::new("nm")
        .args(["-g", "--defined-only", &lib])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let mut set = std::collections::BTreeSet::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        if let Some(name) = line.split_whitespace().nth(2) {
            set.insert(name.to_string());
        }
    }
    Some(set)
}

/// abi-check: two gates plus a metric. First, every symbol in
/// abi/src/symbols.rs (the implemented inventory) must actually be
/// exported by the take-charge libc.a — the inventory is a promise, not
/// an aspiration. Second, coverage against the authoritative musl dynsym
/// list (gen-abi) is reported, with the missing set written to
/// target/abi-missing.txt; not yet a failure — the ratchet to 100% is
/// the phase 1 gate. Needs dist's libc.a; without it only a notice is
/// printed.
fn abi_check() -> i32 {
    let triple = host_triple();
    let arch = musl_arch(&triple);
    eprintln!("== abi-check");
    let Some(exports) = libc_a_exports(&triple) else {
        eprintln!("abi-check: dist/{triple}/lib/libc.a missing; run `cargo xtask dist` (coverage skipped)");
        return 0;
    };
    // Gate 1: inventory ⊆ exports. symbols.rs is data-only (contract
    // crate); its string literals are exactly the inventory names.
    let inv_src = std::fs::read_to_string("abi/src/symbols.rs").expect("abi/src/symbols.rs");
    let mut missing_inv = Vec::new();
    for (i, _) in inv_src.match_indices('"') {
        // take alternating open quotes
        let rest = &inv_src[i + 1..];
        if let Some(end) = rest.find('"') {
            let name = &rest[..end];
            if !name.is_empty()
                && !name.contains(' ')
                && !exports.contains(name)
                && !missing_inv.contains(&name.to_string())
            {
                missing_inv.push(name.to_string());
            }
        }
    }
    // match_indices visits closing quotes too; dedup handled above, and a
    // closing-quote "name" is the text BETWEEN two entries (", ") which
    // contains a space or is empty — filtered out.
    if !missing_inv.is_empty() {
        eprintln!("abi-check: inventory symbols not exported by libc.a:");
        for n in &missing_inv {
            eprintln!("  {n}");
        }
        return 1;
    }
    // Gate 2 (metric): coverage of the real musl dynsym.
    let list_path = musl_symbols_path(arch);
    let Some(list) = read_symbol_list(&list_path) else {
        eprintln!("abi-check: {list_path} missing; run `cargo xtask gen-abi` (coverage skipped)");
        return 0;
    };
    let total = list.len();
    let mut missing = Vec::new();
    for (ty, name) in &list {
        if !exports.contains(name) {
            missing.push(format!("{ty} {name}"));
        }
    }
    let have = total - missing.len();
    std::fs::create_dir_all("target").ok();
    std::fs::write("target/abi-missing.txt", missing.join("\n") + "\n").ok();
    eprintln!(
        "abi-check: musl dynsym coverage {have}/{total} ({:.1}%); missing list: target/abi-missing.txt",
        100.0 * have as f64 / total as f64
    );
    // Coverage ratchet: the floor only moves up. Update the file in the
    // same commit that adds symbols; a drop fails ci.
    let floor_path = "abi/coverage-floor.txt";
    let floor: usize = std::fs::read_to_string(floor_path)
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0);
    if have < floor {
        eprintln!("abi-check: coverage {have} fell below the ratchet floor {floor} ({floor_path})");
        return 1;
    }
    if have > floor {
        std::fs::write(floor_path, format!("{have}\n")).ok();
        eprintln!("abi-check: ratchet floor {floor} -> {have} ({floor_path}; commit it)");
    }
    eprintln!("abi-check: inventory ok (symbols.rs families all exported)");
    0
}

/// Build the real musl (from the pinned headers/musl clone) as the ABI
/// oracle — cached under target/musl-build/<arch> — and regenerate the
/// checked-in authoritative dynsym list abi/musl-symbols/<arch>.txt from
/// its libc.so. The list is committed so abi-check works on any checkout.
fn gen_abi() -> i32 {
    let triple = host_triple();
    let arch = musl_arch(&triple);
    if !std::path::Path::new("headers/musl/configure").is_file() {
        eprintln!("gen-abi: headers/musl missing; run scripts/fetch-musl.sh");
        return 1;
    }
    let build = format!("target/musl-build/{arch}");
    let so = format!("{build}/lib/libc.so");
    if !std::path::Path::new(&so).is_file() {
        eprintln!("== gen-abi: building real musl (oracle) in {build}");
        std::fs::create_dir_all(&build).expect("mkdir musl build");
        let script = format!(
            "cd {build} && ../../../headers/musl/configure >configure.log 2>&1 && \
             make -j4 >make.log 2>&1"
        );
        let ok = matches!(
            Command::new("sh").args(["-c", &script]).status(),
            Ok(s) if s.success()
        );
        if !ok || !std::path::Path::new(&so).is_file() {
            eprintln!("gen-abi: musl build failed; see {build}/configure.log, {build}/make.log");
            return 1;
        }
    }
    let out = Command::new("nm")
        .args(["-D", "--defined-only", &so])
        .output()
        .expect("nm");
    if !out.status.success() {
        eprintln!("gen-abi: nm failed");
        return 1;
    }
    let mut rows: Vec<String> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| {
            let mut it = l.split_whitespace();
            let _addr = it.next()?;
            let ty = it.next()?;
            let name = it.next()?;
            Some(format!("{ty} {name}"))
        })
        .collect();
    rows.sort_by(|a, b| a[2..].cmp(&b[2..]));
    let version = std::fs::read_to_string("headers/musl/VERSION")
        .unwrap_or_default()
        .trim()
        .to_string();
    let header = format!(
        "# musl {version} dynamic ABI, arch {arch}: nm -D --defined-only libc.so\n\
         # of a stock build of the pinned headers/musl clone.\n\
         # Regenerate with `cargo xtask gen-abi`; abi-check diffs exports against it.\n"
    );
    std::fs::create_dir_all("abi/musl-symbols").expect("mkdir");
    let path = musl_symbols_path(arch);
    std::fs::write(&path, header + &rows.join("\n") + "\n").expect("write list");
    eprintln!("gen-abi: {path} ({} symbols)", rows.len());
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
    let stages: &[Stage] = &[("check", check as fn() -> i32)];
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
    // After dist: libc.a is fresh, so the inventory gate and the coverage
    // metric run against what this change actually exports.
    let c = abi_check();
    if c != 0 {
        eprintln!("ci: stage abi-check failed");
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
    // Real-program smoke: zlib's self-test + minigzip roundtrip against
    // the take-charge libc.a (fetched out-of-band, skipped when absent).
    if std::path::Path::new("tests/smoke/zlib/upstream/zlib.h").is_file() {
        let c = smoke();
        if c != 0 {
            eprintln!("ci: stage smoke failed");
            return c;
        }
    } else {
        eprintln!("(zlib smoke skipped: run scripts/fetch-zlib.sh to enable)");
    }
    eprintln!("(hardening/bench/fuzz stages follow the phasing; see docs/)");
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
// The src/math/ ulp suites need fenv.h (mtest.h: fesetround/
// fetestexcept) — TODO phase 2 with fenv; until then libm is gated by
// strtod_simple (sin-generated inputs) + the crate's differential tests.
const LIBC_TEST_SUBSET: &[&str] = &[
    "string_memcpy",
    "string_memset",
    "strtol",
    "strtod",
    "strtof",
    "snprintf",
    "sscanf",
    "ungetc",
    "string",
    "string_strchr",
    "string_strcspn",
    "string_strstr",
    "string_memmem",
    "qsort",
    "random",
    "fnmatch",
    "search_tsearch",
    "search_hsearch",
    "search_insque",
    "search_lsearch",
    "time",
    "strftime",
    // pthread core. No pthread_rwlock functional test exists upstream
    // (rwlock is covered by thread/tests/pthread.rs).
    "pthread_mutex",
    "pthread_mutex_pi",
    "pthread_robust",
    "pthread_cond",
    "pthread_tsd",
    "sem_init",
    // SysV IPC roundtrips (fork + ftok + shm/sem/msg). The mqueue and
    // crypt coverage lives in cabi/tests and cstd (upstream's crypt.c
    // asserts the MD5 scheme we deliberately dropped, SECURITY.md).
    "ipc_msg",
    "ipc_sem",
    "ipc_shm",
    "wcsstr",
    "wcstol",
    "strtod_simple",
    // Locale / iconv / wide stdio (phase W).
    "iconv_open",
    "mbc",
    "clocale_mbfuncs",
    "swprintf",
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

/// Real-program smoke: build zlib (zlib license, pinned clone) against
/// the take-charge sysroot + libc.a, run its self-test (test/example)
/// and a minigzip compress/decompress roundtrip. TODO phase 2: busybox,
/// sqlite, TLS stacks.
fn smoke() -> i32 {
    let triple = host_triple();
    let lib = format!("dist/{triple}/lib/libc.a");
    let inc = format!("dist/{triple}/include");
    let z = "tests/smoke/zlib/upstream";
    if !std::path::Path::new(&lib).is_file() {
        eprintln!("smoke: {lib} missing; run `cargo xtask dist` first");
        return 1;
    }
    if !std::path::Path::new(z).join("zlib.h").is_file() {
        eprintln!("smoke: {z} missing; run scripts/fetch-zlib.sh");
        return 1;
    }
    let out = "target/zlib-smoke";
    std::fs::create_dir_all(out).expect("mkdir");
    let cflags = [
        "-std=c99",
        "-O1",
        "-D_POSIX_C_SOURCE=200809L",
        "-DHAVE_UNISTD_H",
        "-DHAVE_STDARG_H",
        "-ffreestanding",
        "-fno-builtin",
        "-nostdinc",
        "-w",
    ];
    let sources = [
        "adler32", "compress", "crc32", "deflate", "gzclose", "gzlib", "gzread", "gzwrite",
        "infback", "inffast", "inflate", "inftrees", "trees", "uncompr", "zutil",
    ];
    let mut objs: Vec<String> = Vec::new();
    let compile = |src: String, obj: &str| -> i32 {
        let mut c = Command::new("cc");
        c.args(cflags)
            .arg(format!("-I{inc}"))
            .arg(format!("-I{z}"))
            .args(["-c", &src, "-o", obj]);
        match c.status() {
            Ok(s) if s.success() => 0,
            _ => {
                eprintln!("smoke: compiling {src} failed");
                1
            }
        }
    };
    for s in sources {
        let obj = format!("{out}/{s}.o");
        let code = compile(format!("{z}/{s}.c"), &obj);
        if code != 0 {
            return code;
        }
        objs.push(obj);
    }
    for test in ["example", "minigzip"] {
        let obj = format!("{out}/{test}.o");
        let code = compile(format!("{z}/test/{test}.c"), &obj);
        if code != 0 {
            return code;
        }
        let mut link = Command::new("cc");
        link.args(["-static", "-nostdlib", "-fPIE"])
            .arg(&obj)
            .args(&objs)
            .arg(&lib)
            .args(["-o", &format!("{out}/{test}")]);
        let ok = matches!(link.status(), Ok(s) if s.success());
        if !ok {
            eprintln!("smoke: linking {test} failed");
            return 1;
        }
    }
    // TCP echo smoke first: sockets + inet text parsing -nostdlib.
    let mut tcp = Command::new("cc");
    tcp.args([
        "-std=c99",
        "-O1",
        "-ffreestanding",
        "-fno-builtin",
        "-nostdinc",
        "-w",
    ])
    .arg(format!("-I{inc}"))
    .args(["-static", "-nostdlib", "-fPIE", "tests/smoke/tcpecho.c"])
    .arg(&lib)
    .args(["-o", &format!("{out}/tcpecho")]);
    if !matches!(tcp.status(), Ok(s) if s.success()) {
        eprintln!("smoke: tcpecho build failed");
        return 1;
    }
    eprintln!("== tcp echo (sockets + inet_pton/ntop on our libc; expect 42)");
    match Command::new(format!("{out}/tcpecho")).status() {
        Ok(s) if s.code() == Some(42) => {}
        s => {
            eprintln!("smoke: tcpecho failed: {s:?}");
            return 1;
        }
    }
    // Interface enumeration smoke: getifaddrs + if_* via netlink -nostdlib.
    let mut ifs = Command::new("cc");
    ifs.args([
        "-std=c99",
        "-O1",
        "-ffreestanding",
        "-fno-builtin",
        "-nostdinc",
        "-w",
    ])
    .arg(format!("-I{inc}"))
    .args(["-static", "-nostdlib", "-fPIE", "tests/smoke/ifaddrs.c"])
    .arg(&lib)
    .args(["-o", &format!("{out}/ifaddrs")]);
    if !matches!(ifs.status(), Ok(s) if s.success()) {
        eprintln!("smoke: ifaddrs build failed");
        return 1;
    }
    eprintln!("== ifaddrs (getifaddrs/if_* over netlink on our libc; expect 42)");
    match Command::new(format!("{out}/ifaddrs")).status() {
        Ok(s) if s.code() == Some(42) => {}
        s => {
            eprintln!("smoke: ifaddrs failed: {s:?}");
            return 1;
        }
    }
    // Resolver smoke: getaddrinfo against a local DNS stub.
    let code = smoke_resolver(&inc, &lib);
    if code != 0 {
        return code;
    }
    eprintln!("== zlib self-test (test/example on our libc)");
    match Command::new(format!("{out}/example")).status() {
        Ok(s) if s.success() => {}
        s => {
            eprintln!("smoke: zlib example failed: {s:?}");
            return 1;
        }
    }
    eprintln!("== minigzip roundtrip (compress | decompress == identity)");
    let data: Vec<u8> = (0u32..60_000)
        .flat_map(|i| {
            let b = [b"the quick brown fox ", b"jumps over lazy dog "][i as usize % 2];
            b[(i as usize / 2) % b.len()..][..1].to_vec()
        })
        .collect();
    std::fs::write(format!("{out}/mg.txt"), &data).expect("write");
    let sh = format!(
        "{out}/minigzip < {out}/mg.txt > {out}/mg.gz && \
         {out}/minigzip -d < {out}/mg.gz > {out}/mg.out && \
         cmp {out}/mg.txt {out}/mg.out && gunzip -t {out}/mg.gz"
    );
    match Command::new("sh").args(["-c", &sh]).status() {
        Ok(s) if s.success() => {}
        s => {
            eprintln!("smoke: minigzip roundtrip failed: {s:?}");
            return 1;
        }
    }
    eprintln!("smoke: zlib ok (self-test + roundtrip, host gunzip validates)");
    if std::path::Path::new("tests/smoke/busybox/upstream/Makefile").is_file() {
        return smoke_busybox(&triple, &lib);
    }
    eprintln!("(busybox smoke skipped: run scripts/fetch-busybox.sh to enable)");
    0
}

/// Resolver smoke: start the dnsstub helper (xtask/src/bin/dnsstub.rs)
/// on a 127.0.0.1 high port, point the resolver at it via the steelc
/// test extensions (STEELC_RESOLV_CONF + STEELC_DNS_PORT, documented
/// in SECURITY.md) and run tests/smoke/dnslookup.c -nostdlib against
/// the take-charge libc.a: numeric getaddrinfo/getnameinfo, a real
/// A+AAAA lookup against the stub, the cached repeat, gethostbyname.
fn smoke_resolver(inc: &str, lib: &str) -> i32 {
    use std::io::{BufRead, BufReader};
    let out = "target/dns-smoke";
    std::fs::create_dir_all(out).expect("mkdir");
    // Build the stub (plain host binary of the xtask package).
    let mut c = Command::new("cargo");
    c.args(["build", "-p", "xtask", "--bin", "dnsstub"]);
    let code = run("dnsstub (build)", c);
    if code != 0 {
        return code;
    }
    // Build the -nostdlib smoke client against the dist artifacts.
    let exe = format!("{out}/dnslookup");
    let mut cc = Command::new("cc");
    cc.args([
        "-std=c99",
        "-O1",
        "-ffreestanding",
        "-fno-builtin",
        "-nostdinc",
        "-w",
    ])
    .arg(format!("-I{inc}"))
    .args(["-static", "-nostdlib", "-fPIE", "tests/smoke/dnslookup.c"])
    .arg(lib)
    .args(["-o", &exe]);
    let code = run("cc dnslookup (resolver smoke, -nostdlib)", cc);
    if code != 0 {
        return code;
    }
    // Start the stub and read the port it bound.
    let mut stub = match Command::new("target/debug/dnsstub")
        .stdout(std::process::Stdio::piped())
        .spawn()
    {
        Ok(s) => s,
        Err(e) => {
            eprintln!("smoke: dnsstub failed to start: {e}");
            return 1;
        }
    };
    let port = {
        let so = stub.stdout.take().expect("stub stdout");
        let mut line = String::new();
        BufReader::new(so).read_line(&mut line).ok();
        line.trim().to_string()
    };
    let cleanup = |stub: &mut std::process::Child| {
        let _ = stub.kill();
        let _ = stub.wait();
    };
    if port.parse::<u16>().is_err() {
        eprintln!("smoke: dnsstub reported no port");
        cleanup(&mut stub);
        return 1;
    }
    let resolv = format!("{out}/resolv.conf");
    if std::fs::write(
        &resolv,
        "nameserver 127.0.0.1\noptions timeout:2 attempts:2\n",
    )
    .is_err()
    {
        eprintln!("smoke: cannot write {resolv}");
        cleanup(&mut stub);
        return 1;
    }
    eprintln!("== dnslookup (getaddrinfo vs dnsstub :{port}; expect 42)");
    let status = Command::new(&exe)
        .env("STEELC_RESOLV_CONF", &resolv)
        .env("STEELC_DNS_PORT", &port)
        .status();
    cleanup(&mut stub);
    match status {
        Ok(s) if s.code() == Some(42) => {
            eprintln!("smoke: resolver ok (stub A/AAAA, cache, gethostbyname)");
            0
        }
        s => {
            eprintln!("smoke: dnslookup failed: {s:?}");
            1
        }
    }
}

/// busybox smoke: build a minimal applet set (steelc.config) against
/// the take-charge sysroot headers, link by hand against libc.a and
/// run the applets with verified output.
fn smoke_busybox(triple: &str, lib: &str) -> i32 {
    let bb = "tests/smoke/busybox/upstream";
    let inc = std::fs::canonicalize(format!("dist/{triple}/include")).expect("include dir");
    let lib_abs = std::fs::canonicalize(lib).expect("libc.a");
    // Config: our checked-in applet selection.
    if std::fs::copy("tests/smoke/busybox/steelc.config", format!("{bb}/.config")).is_err() {
        eprintln!("smoke: cannot install steelc.config");
        return 1;
    }
    let run_in = |dir: &str, prog: &str, args: &[&str]| -> bool {
        matches!(
            Command::new(prog).args(args).current_dir(dir).status(),
            Ok(s) if s.success()
        )
    };
    if !run_in(bb, "make", &["-s", "oldconfig"]) {
        eprintln!("smoke: busybox oldconfig failed");
        return 1;
    }
    let extra = format!(
        "-nostdinc -I{} -D_GNU_SOURCE -fno-builtin -w",
        inc.display()
    );
    if !run_in(
        bb,
        "make",
        &[
            "-j4",
            "-s",
            "CC=gcc",
            &format!("EXTRA_CFLAGS={extra}"),
            "busybox_unstripped",
        ],
    ) {
        // trylink's own final link fails against glibc; the .o/.a files
        // we need are still produced, so only the archives matter here.
    }
    // Manual link: applets + archives + our libc.a in one group.
    let mut libs: Vec<String> = Vec::new();
    for entry in walk_lib_a(std::path::Path::new(bb)) {
        libs.push(entry);
    }
    if libs.is_empty() {
        eprintln!("smoke: busybox archives missing (build failed?)");
        return 1;
    }
    let mut link = Command::new("cc");
    link.current_dir(bb)
        .args([
            "-static",
            "-nostdlib",
            "-fPIE",
            "-Wl,-u,main",
            "-Wl,--start-group",
            "applets/built-in.o",
        ])
        .args(&libs)
        .arg(lib_abs.as_os_str())
        .args(["-Wl,--end-group", "-o", "bb_steelc"]);
    if !matches!(link.status(), Ok(s) if s.success()) {
        eprintln!("smoke: busybox link failed");
        return 1;
    }
    // Applet symlinks + verified runs.
    let applets = [
        "echo", "true", "false", "pwd", "wc", "head", "basename", "cat",
    ];
    for a in applets {
        let _ = std::fs::remove_file(format!("{bb}/{a}"));
        if std::os::unix::fs::symlink("bb_steelc", format!("{bb}/{a}")).is_err() {
            eprintln!("smoke: symlink {a} failed");
            return 1;
        }
    }
    let sh = |script: String| -> bool {
        matches!(
            Command::new("sh").args(["-ce", &script]).current_dir(bb).status(),
            Ok(s) if s.success()
        )
    };
    eprintln!("== busybox applets on our libc (echo/true/false/wc/head/basename/cat)");
    let checks = [
        r#"[ "$(./echo hello busybox)" = "hello busybox" ]"#,
        r#"./true"#,
        r#"! ./false"#,
        r#"[ -n "$(./pwd)" ]"#,
        r#"[ "$(printf 'a
b
c
' | ./wc -l)" = "3" ]"#,
        r#"[ "$(printf 'a
b
c
' | ./head -n 2 | ./wc -l)" = "2" ]"#,
        r#"[ "$(./basename /usr/lib/x.so.1)" = "x.so.1" ]"#,
        r#"echo roundtrip > bb.txt && [ "$(./cat bb.txt)" = "roundtrip" ] && rm bb.txt"#,
    ];
    for c in checks {
        if !sh(c.to_string()) {
            eprintln!("smoke: busybox check failed: {c}");
            return 1;
        }
    }
    eprintln!("smoke: busybox ok ({} applets verified)", applets.len());
    0
}

/// All lib.a archives under the busybox tree.
fn walk_lib_a(root: &std::path::Path) -> Vec<String> {
    let mut v = Vec::new();
    let Ok(rd) = std::fs::read_dir(root) else {
        return v;
    };
    for e in rd.flatten() {
        let p = e.path();
        if p.is_dir() {
            v.extend(walk_lib_a(&p));
        } else if p.file_name().is_some_and(|n| n == "lib.a") {
            // Paths relative to the busybox dir for the link invocation.
            if let Ok(rel) = p.strip_prefix("tests/smoke/busybox/upstream") {
                v.push(rel.display().to_string());
            }
        }
    }
    v
}
