use ironposh_test_support::e2e_pwsh_config;
use std::fmt::Write as _;
use std::io::Write;
use std::process::{Command, Stdio};

/// Spawn the client in `-c` mode wired to the lab, with piped stdin/stdout.
fn lab_client_cmd(script: &str) -> Command {
    let cfg = e2e_pwsh_config::load_from_env_or_default();
    let bin = env!("CARGO_BIN_EXE_ironposh-client-tokio");
    let mut cmd = Command::new(bin);

    cmd.arg("--server").arg(&cfg.hostname);
    cmd.arg("--port").arg(&cfg.port);
    cmd.arg("--username").arg(&cfg.username);
    cmd.arg("--password").arg(&cfg.password);
    if let Some(domain) = cfg.domain.as_deref() {
        cmd.arg("--domain").arg(domain);
    }
    if cfg.https {
        cmd.arg("--https");
    }
    if cfg.insecure {
        cmd.arg("--insecure");
    }
    // Negotiate over HTTP seals; the default Basic is refused on plain HTTP.
    let auths = crate::auths::auths_from_env_or_default();
    cmd.arg("--auth-method")
        .arg(auths.first().copied().unwrap_or("negotiate"));
    cmd.arg("-c").arg(script);
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd
}

/// Feeds piped stdin to a remote pipeline that consumes `$input`. Each stdin line
/// is sent as a `PIPELINE_INPUT` object, then `END_OF_PIPELINE_INPUT` closes the
/// collection; the remote `$input | ForEach-Object` echoes each back. Proves the
/// whole input path end-to-end (CreatePipeline NoInput=false → send → server).
#[test]
#[ignore = "e2e test: requires reachable WinRM server + valid credentials"]
fn piped_stdin_is_fed_to_remote_pipeline() {
    let mut cmd = lab_client_cmd("$input | ForEach-Object { \"GOT:$_\" }");
    let log_file = std::env::temp_dir().join(format!(
        "ironposh-client-tokio.pipeline-input-e2e.{}.log",
        std::process::id()
    ));
    cmd.env("IRONPOSH_TOKIO_LOG_FILE", log_file.as_os_str());

    let mut child = cmd.spawn().expect("spawn client");
    // Write the input then drop stdin to signal EOF.
    child
        .stdin
        .take()
        .expect("child stdin")
        .write_all(b"alpha\nbeta\n")
        .expect("write stdin");

    let out = child.wait_with_output().expect("wait for client");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);

    assert!(
        out.status.success(),
        "command failed. stdout={stdout} stderr={stderr}"
    );

    // Exact ordered delivery: each input arrives once, in order (catches drops,
    // duplicates, and reordering). `GOT:` slicing also drops any terminal-escape
    // prefix on the first line.
    let got: Vec<String> = stdout
        .lines()
        .filter_map(|line| {
            let line = line.trim();
            line.find("GOT:").map(|i| line[i..].to_string())
        })
        .collect();
    assert_eq!(
        got,
        ["GOT:alpha", "GOT:beta"],
        "pipeline input not delivered in order. stdout={stdout} stderr={stderr}"
    );
}

/// Feeds enough piped lines to exceed `MaxEnvelopeSize`, forcing the input across
/// multiple ordered `Send`s. Guards the chunking path: a single oversized Send
/// faults the provider host (`InternalError`), and naive multi-Send framing splits
/// the PSRP fragments across connections — both regress here, not in the 2-line case.
/// Asserts every line round-trips exactly once, in order, across the chunk boundary.
#[test]
#[ignore = "e2e test: requires reachable WinRM server + valid credentials"]
fn piped_stdin_multichunk_is_fed_to_remote_pipeline() {
    const LINES: usize = 6000;

    let mut cmd = lab_client_cmd("$input | ForEach-Object { \"GOT:$_\" }");
    let log_file = std::env::temp_dir().join(format!(
        "ironposh-client-tokio.pipeline-input-multichunk-e2e.{}.log",
        std::process::id()
    ));
    cmd.env("IRONPOSH_TOKIO_LOG_FILE", log_file.as_os_str());

    let mut child = cmd.spawn().expect("spawn client");
    let mut input = String::new();
    for i in 1..=LINES {
        writeln!(input, "line{i}").expect("write line to input buffer");
    }
    child
        .stdin
        .take()
        .expect("child stdin")
        .write_all(input.as_bytes())
        .expect("write stdin");

    let out = child.wait_with_output().expect("wait for client");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);

    assert!(out.status.success(), "command failed. stderr={stderr}");

    let got: Vec<String> = stdout
        .lines()
        .filter_map(|line| {
            let line = line.trim();
            line.find("GOT:").map(|i| line[i..].to_string())
        })
        .collect();
    let expected: Vec<String> = (1..=LINES).map(|i| format!("GOT:line{i}")).collect();
    assert_eq!(
        got.len(),
        LINES,
        "expected {LINES} echoed lines, got {}. stderr={stderr}",
        got.len()
    );
    assert_eq!(
        got, expected,
        "multi-chunk pipeline input not delivered in order across the chunk boundary"
    );
}
