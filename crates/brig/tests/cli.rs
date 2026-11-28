use std::process::Command;

fn brig(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_brig"))
        .args(args)
        .env_remove("BRIGALOW_TOKEN")
        .output()
        .unwrap()
}

#[test]
fn help_is_successful_and_lists_every_command() {
    for flag in ["--help", "-h", "help"] {
        let out = brig(&[flag]);
        assert!(out.status.success(), "{flag}");
        let text = String::from_utf8(out.stdout).unwrap();
        assert!(text.contains("brig audit verify") && text.contains("brig sign"));
    }
    let out = brig(&["sign", "--help"]);
    assert!(out.status.success());
    let text = String::from_utf8(out.stdout).unwrap();
    for needle in ["--format", "--ca-file", "--wait", "BRIGALOW_TOKEN"] {
        assert!(text.contains(needle), "{needle}");
    }
}

#[test]
fn sign_usage_errors_fail_before_contacting_a_server() {
    // Unroutable documentation address: a network attempt would surface as a connection error.
    let out = brig(&[
        "sign",
        "--server",
        "https://192.0.2.1",
        "--org",
        "00000000-0000-4000-8000-000000000001",
        "--project",
        "00000000-0000-4000-8000-000000000002",
        "--policy",
        "release",
        "artifact.bin",
    ]);
    assert!(!out.status.success());
    let text = String::from_utf8(out.stderr).unwrap();
    assert!(text.contains("required:"), "{text}");
}
