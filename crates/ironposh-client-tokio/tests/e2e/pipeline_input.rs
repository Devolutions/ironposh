use ironposh_test_support::e2e_pwsh_config;
use std::io::Write;
use std::process::{Command, Stdio};

/// Feeds piped stdin to a remote pipeline that consumes `$input`. Each stdin line
/// is sent as a `PIPELINE_INPUT` object, then `END_OF_PIPELINE_INPUT` closes the
/// collection; the remote `$input | ForEach-Object` echoes each back. Proves the
/// whole input path end-to-end (CreatePipeline NoInput=false → send → server).
#[test]
#[ignore = "e2e test: requires reachable WinRM server + valid credentials"]
fn piped_stdin_is_fed_to_remote_pipeline() {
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
    cmd.arg("-c").arg("$input | ForEach-Object { \"GOT:$_\" }");

    let log_file = std::env::temp_dir().join(format!(
        "ironposh-client-tokio.pipeline-input-e2e.{}.log",
        std::process::id()
    ));
    cmd.env("IRONPOSH_TOKIO_LOG_FILE", log_file.as_os_str());
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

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
