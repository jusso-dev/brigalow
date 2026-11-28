use brigalow_core::policy::{Format, Policy, RequestState, SignRequest, Submission};
use futures_util::StreamExt;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    ffi::OsString,
    io::{Read, Write},
    path::{Path, PathBuf},
};
use uuid::Uuid;
/// Static, body-free description of an HTTP failure, so nothing server-supplied is echoed.
fn rejection(status: reqwest::StatusCode) -> &'static str {
    match status.as_u16() {
        401 => "server rejected credentials (BRIGALOW_TOKEN invalid or expired); no signature written",
        403 => "server refused: credential not permitted for this project or policy; no signature written",
        404 => "server reported not found (organisation, project, policy or request); no signature written",
        409 => "server reported a conflict (duplicate request ID); no signature written",
        413 => "server refused an oversized request; no signature written",
        422 | 400 => "server rejected request as invalid; no signature written",
        429 => "server rate limit reached; wait before retrying; no signature written",
        500..=599 => "server error; no signature written",
        _ => "server rejected request; no signature written",
    }
}
async fn bounded(response: reqwest::Response) -> Result<Vec<u8>, &'static str> {
    if !response.status().is_success() {
        return Err(rejection(response.status()));
    }
    let mut bytes = vec![];
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|_| "cannot read server response")?;
        if bytes.len() + chunk.len() > 1048576 {
            return Err("server response too large");
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}
fn write_new(path: &Path, bytes: &[u8]) -> Result<(), &'static str> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .map_err(|_| "cannot create output (existing files are never overwritten)")?;
    if file.write_all(bytes).and_then(|_| file.sync_all()).is_err() {
        let _ = std::fs::remove_file(path);
        return Err("cannot write output");
    }
    Ok(())
}
/// Default and maximum time `brig sign` polls a pending request before giving up. The maximum
/// matches the longest approval expiry (seven days).
const DEFAULT_WAIT_SECS: u64 = 300;
const MAX_WAIT_SECS: u64 = 604_800;
/// `--wait <seconds>`: how long to poll for approvals, gates and windows (1 to 604800, default 300).
fn wait_seconds(value: Option<&str>) -> Result<u64, &'static str> {
    let Some(value) = value else {
        return Ok(DEFAULT_WAIT_SECS);
    };
    match value.parse::<u64>() {
        Ok(seconds) if (1..=MAX_WAIT_SECS).contains(&seconds) && !value.starts_with('+') => {
            Ok(seconds)
        }
        _ => Err("--wait must be whole seconds from 1 to 604800"),
    }
}
pub const USAGE: &str = "usage: brig sign --server <https-url> --org <uuid> --project <uuid> --policy <uuid|name> --output <path> [--format raw|cms] [--ca-file <pem>] [--wait <seconds>] <artifact>

Hashes the artifact locally (SHA-256) and submits only the digest. Requires BRIGALOW_TOKEN.
Writes <output>, plus <output>.tsr and <output>.dsse.json when the policy adds them.
Existing files are never overwritten. A submitted request is never retried; if polling stops,
query the printed request ID instead of resubmitting.";

#[derive(Debug)]
struct Args {
    org: Uuid,
    project: Uuid,
    base: reqwest::Url,
    policy: String,
    format: Format,
    output: PathBuf,
    artifact: PathBuf,
    ca_file: Option<String>,
    wait: u64,
}

/// Every output path `brig sign` may create for `output`.
fn output_paths(output: &Path) -> [PathBuf; 3] {
    [
        output.to_path_buf(),
        PathBuf::from(format!("{}.tsr", output.display())),
        PathBuf::from(format!("{}.dsse.json", output.display())),
    ]
}

/// Validate every argument and local precondition before any network call, so a usage mistake
/// can never consume an approval, gate run or release-window signature.
fn parse(args: &[OsString]) -> Result<Args, &'static str> {
    let mut options = BTreeMap::new();
    let mut file = None;
    let mut i = 0;
    while i < args.len() {
        let value = args[i].to_str().ok_or("arguments must be UTF-8")?;
        if value.starts_with("--") {
            if ![
                "--policy",
                "--format",
                "--project",
                "--org",
                "--server",
                "--output",
                "--ca-file",
                "--wait",
            ]
            .contains(&value)
                || i + 1 >= args.len()
                || options
                    .insert(
                        value,
                        args[i + 1].to_str().ok_or("arguments must be UTF-8")?,
                    )
                    .is_some()
            {
                return Err("invalid or duplicate option");
            }
            i += 2;
        } else {
            if file.replace(PathBuf::from(&args[i])).is_some() {
                return Err("expected one artifact");
            }
            i += 1;
        }
    }
    let required = |name| {
        options
            .get(name)
            .copied()
            .ok_or("required: --server --org --project --policy --output and artifact")
    };
    let org: Uuid = required("--org")?
        .parse()
        .map_err(|_| "invalid organisation")?;
    let project: Uuid = required("--project")?
        .parse()
        .map_err(|_| "invalid project")?;
    let mut base = reqwest::Url::parse(required("--server")?).map_err(|_| "invalid server URL")?;
    if base.scheme() != "https"
        || base.host_str().is_none()
        || !base.username().is_empty()
        || base.password().is_some()
        || base.query().is_some()
        || base.fragment().is_some()
    {
        return Err("server requires HTTPS without URL credentials");
    }
    base.set_path("/");
    let policy = required("--policy")?;
    if policy.parse::<Uuid>().is_err()
        && (policy.is_empty()
            || policy.len() > 64
            || !policy
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'))
    {
        return Err("invalid policy name");
    }
    let format = match options.get("--format").copied().unwrap_or("raw") {
        "raw" => Format::Raw,
        "cms" => Format::Cms,
        _ => return Err("format must be raw or cms"),
    };
    let output = PathBuf::from(required("--output")?);
    if output.as_os_str().is_empty() || output.file_name().is_none() {
        return Err("--output must name a file");
    }
    // The final create_new needs an existing directory; check now rather than after signing.
    let parent = match output.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    if !parent.is_dir() {
        return Err("output directory does not exist");
    }
    if output_paths(&output).iter().any(|path| path.exists()) {
        return Err("output already exists (existing files are never overwritten)");
    }
    let artifact = file.ok_or("artifact required")?;
    // Open (not just stat) so an unreadable artifact fails before any network call.
    if !artifact.is_file() || std::fs::File::open(&artifact).is_err() {
        return Err("cannot read artifact");
    }
    Ok(Args {
        org,
        project,
        base,
        policy: policy.to_string(),
        format,
        output,
        artifact,
        ca_file: options.get("--ca-file").map(|v| v.to_string()),
        wait: wait_seconds(options.get("--wait").copied())?,
    })
}

/// Explain a final non-signed state, or a response that does not match what was submitted.
fn outcome_error(
    result: &SignRequest,
    submission: &Submission,
    policy: Uuid,
    project: Uuid,
) -> Option<&'static str> {
    match result.state {
        RequestState::Signed => {}
        RequestState::Rejected => {
            return Some("request rejected (denied, policy or gate); no signature written")
        }
        RequestState::Expired => {
            return Some("request expired before approval; no signature written")
        }
        RequestState::Failed => return Some("signing failed on the server; no signature written"),
        RequestState::AwaitingApproval | RequestState::Gating | RequestState::Signing => {
            return Some("approval still pending; query the submitted request ID (do not resubmit)")
        }
    }
    if result.submission.request_id != submission.request_id
        || result.submission.digest != submission.digest
        || result.submission.policy != policy
        || result.submission.format != submission.format
        || result.project != project
    {
        return Some("signature response does not match request");
    }
    None
}

pub async fn run(args: &[OsString]) -> Result<(), &'static str> {
    let Args {
        org,
        project,
        base,
        policy,
        format,
        output,
        artifact: path,
        ca_file,
        wait,
    } = parse(args)?;
    let token = std::env::var("BRIGALOW_TOKEN")
        .ok()
        .filter(|token| !token.is_empty())
        .ok_or("BRIGALOW_TOKEN required")?;
    let mut builder = reqwest::Client::builder()
        .https_only(true)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(120));
    if let Some(path) = ca_file {
        let cert = std::fs::read(path).map_err(|_| "cannot read server CA")?;
        builder = builder.add_root_certificate(
            reqwest::Certificate::from_pem(&cert).map_err(|_| "invalid server CA")?,
        );
    }
    let client = builder
        .build()
        .map_err(|_| "cannot initialise HTTP client")?;
    let url = if let Ok(id) = policy.parse::<Uuid>() {
        base.join(&format!("v1/orgs/{org}/policies/{id}"))
    } else {
        base.join(&format!(
            "v1/orgs/{org}/projects/{project}/policies/{policy}"
        ))
    }
    .map_err(|_| "invalid policy URL")?;
    let policy: Policy = serde_json::from_slice(
        &bounded(
            client
                .get(url)
                .bearer_auth(&token)
                .send()
                .await
                .map_err(|_| "server connection failed")?,
        )
        .await?,
    )
    .map_err(|_| "invalid policy response")?;
    if policy.project != project {
        return Err("policy does not belong to project");
    }
    let name = path
        .file_name()
        .and_then(|v| v.to_str())
        .ok_or("invalid artifact name")?
        .to_string();
    let mut reader = std::fs::File::open(path).map_err(|_| "cannot read artifact")?;
    let mut hash = Sha256::new();
    let mut buffer = [0u8; 65536];
    loop {
        let n = reader
            .read(&mut buffer)
            .map_err(|_| "cannot hash artifact")?;
        if n == 0 {
            break;
        }
        hash.update(&buffer[..n]);
    }
    let submission = Submission {
        request_id: Uuid::new_v4(),
        policy: policy.id,
        digest_alg: brigalow_core::keys::DigestAlgorithm::Sha256,
        digest: hash.finalize().into(),
        artifact_name: name,
        format,
        metadata: Default::default(),
    };
    let url = base
        .join(&format!("v1/orgs/{org}/projects/{project}/sign-requests"))
        .map_err(|_| "invalid signing URL")?;
    eprintln!("Submitting request {}", submission.request_id);
    let response = client
        .post(url)
        .bearer_auth(&token)
        .json(&submission)
        .send()
        .await
        .map_err(|_| "signing request interrupted; check request status before retry")?;
    let mut result: SignRequest = serde_json::from_slice(&bounded(response).await?)
        .map_err(|_| "invalid signing response")?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(wait);
    while matches!(
        result.state,
        RequestState::AwaitingApproval | RequestState::Gating | RequestState::Signing
    ) {
        if std::time::Instant::now() >= deadline {
            return Err("approval still pending; query the submitted request ID (do not resubmit)");
        }
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        let status = base
            .join(&format!("v1/orgs/{org}/requests/{}", submission.request_id))
            .map_err(|_| "invalid status URL")?;
        result = serde_json::from_slice(
            &bounded(
                client
                    .get(status)
                    .bearer_auth(&token)
                    .send()
                    .await
                    .map_err(|_| "cannot retrieve request status")?,
            )
            .await?,
        )
        .map_err(|_| "invalid request status")?;
    }
    if let Some(error) = outcome_error(&result, &submission, policy.id, project) {
        return Err(error);
    }
    let signature = result.output.ok_or("signature missing")?;
    let mut files = vec![];
    if let Some(token) = result.timestamp {
        files.push((PathBuf::from(format!("{}.tsr", output.display())), token));
    }
    if let Some(envelope) = result.attestation {
        files.push((
            PathBuf::from(format!("{}.dsse.json", output.display())),
            serde_json::to_vec(&envelope).map_err(|_| "invalid attestation")?,
        ));
    }
    files.push((output, signature));
    if files.iter().any(|(path, _)| path.exists()) {
        return Err("output already exists");
    }
    let mut created = vec![];
    for (path, bytes) in &files {
        if let Err(error) = write_new(path, bytes) {
            for owned in created {
                let _ = std::fs::remove_file(owned);
            }
            return Err(error);
        }
        created.push(path);
    }
    println!("Signed request {}", submission.request_id);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(args: &[&str]) -> Vec<OsString> {
        args.iter().map(OsString::from).collect()
    }

    fn valid(dir: &Path) -> Vec<String> {
        let artifact = dir.join("artifact.bin");
        std::fs::write(&artifact, b"generated").unwrap();
        [
            "--server",
            "https://signer.test",
            "--org",
            "00000000-0000-4000-8000-000000000001",
            "--project",
            "00000000-0000-4000-8000-000000000002",
            "--policy",
            "release-policy",
            "--output",
            dir.join("artifact.sig").to_str().unwrap(),
            artifact.to_str().unwrap(),
        ]
        .map(String::from)
        .to_vec()
    }

    fn without(args: &[String], option: &str) -> Vec<OsString> {
        let at = args.iter().position(|a| a == option).unwrap();
        let mut args = args.to_vec();
        args.drain(at..at + 2);
        args.iter().map(OsString::from).collect()
    }

    #[test]
    fn arguments_are_fully_checked_before_any_network_call() {
        let dir = tempfile::tempdir().unwrap();
        let args = valid(dir.path());
        let parsed = parse(&os(&args.iter().map(String::as_str).collect::<Vec<_>>())).unwrap();
        assert_eq!(parsed.format, Format::Raw);
        assert_eq!(parsed.wait, DEFAULT_WAIT_SECS);
        assert_eq!(parsed.base.as_str(), "https://signer.test/");

        // A missing --output used to surface only after the server had signed.
        assert!(parse(&without(&args, "--output")).is_err());
        for option in ["--server", "--org", "--project", "--policy"] {
            assert!(parse(&without(&args, option)).is_err(), "{option}");
        }
        // Existing outputs, including companion files, are refused up front.
        for existing in ["artifact.sig", "artifact.sig.tsr", "artifact.sig.dsse.json"] {
            let path = dir.path().join(existing);
            std::fs::write(&path, b"operator-owned").unwrap();
            assert_eq!(
                parse(&os(&args.iter().map(String::as_str).collect::<Vec<_>>())).unwrap_err(),
                "output already exists (existing files are never overwritten)"
            );
            std::fs::remove_file(path).unwrap();
        }
        let mut bad = args.clone();
        bad.extend(["--format".into(), "pem".into()]);
        assert!(parse(&bad.iter().map(OsString::from).collect::<Vec<_>>()).is_err());
        let mut bad = args.clone();
        let policy = bad.iter().position(|a| a == "--policy").unwrap() + 1;
        for name in ["Release", "a/b", "", &"a".repeat(65)] {
            bad[policy] = name.to_string();
            assert!(parse(&bad.iter().map(OsString::from).collect::<Vec<_>>()).is_err());
        }
        let mut bad = args.clone();
        *bad.last_mut().unwrap() = dir.path().join("missing").to_str().unwrap().into();
        assert!(parse(&bad.iter().map(OsString::from).collect::<Vec<_>>()).is_err());
        let mut bad = args.clone();
        let output = bad.iter().position(|a| a == "--output").unwrap() + 1;
        bad[output] = dir
            .path()
            .join("missing-dir/artifact.sig")
            .to_str()
            .unwrap()
            .into();
        assert_eq!(
            parse(&bad.iter().map(OsString::from).collect::<Vec<_>>()).unwrap_err(),
            "output directory does not exist"
        );
        for empty in ["", "..", "/"] {
            bad[output] = empty.into();
            assert_eq!(
                parse(&bad.iter().map(OsString::from).collect::<Vec<_>>()).unwrap_err(),
                "--output must name a file",
                "{empty:?}"
            );
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let unreadable = dir.path().join("unreadable.bin");
            std::fs::write(&unreadable, b"generated").unwrap();
            std::fs::set_permissions(&unreadable, std::fs::Permissions::from_mode(0o000)).unwrap();
            // Root can still open it, so only assert when the permission bit is effective.
            if std::fs::File::open(&unreadable).is_err() {
                let mut bad = args.clone();
                *bad.last_mut().unwrap() = unreadable.to_str().unwrap().into();
                assert_eq!(
                    parse(&bad.iter().map(OsString::from).collect::<Vec<_>>()).unwrap_err(),
                    "cannot read artifact"
                );
            }
        }
        let mut bad = args.clone();
        bad[1] = "http://signer.test".into();
        assert!(parse(&bad.iter().map(OsString::from).collect::<Vec<_>>()).is_err());
    }

    #[test]
    fn final_states_are_reported_for_what_they_are() {
        let submission = Submission {
            request_id: Uuid::from_u128(1),
            policy: Uuid::from_u128(2),
            digest_alg: brigalow_core::keys::DigestAlgorithm::Sha256,
            digest: [7; 32],
            artifact_name: "artifact.bin".into(),
            format: Format::Raw,
            metadata: Default::default(),
        };
        let project = Uuid::from_u128(3);
        let request = |state| SignRequest {
            submission: submission.clone(),
            project,
            requester: "ci".into(),
            verified_claims: Default::default(),
            state,
            policy: None,
            key: None,
            output: None,
            timestamp: None,
            failure: None,
            approval: None,
            principal: None,
            window: None,
            gate_results: vec![],
            attestation: None,
            remote: None,
        };
        let check =
            |result: &SignRequest| outcome_error(result, &submission, submission.policy, project);
        assert_eq!(check(&request(RequestState::Signed)), None);
        assert!(check(&request(RequestState::Rejected))
            .unwrap()
            .contains("rejected"));
        assert!(check(&request(RequestState::Expired))
            .unwrap()
            .contains("expired"));
        assert!(check(&request(RequestState::Failed))
            .unwrap()
            .contains("failed"));
        // Pending wording stays recognisable to scripts/operator_release.py as uncertain.
        assert!(check(&request(RequestState::AwaitingApproval))
            .unwrap()
            .starts_with("approval still pending"));
        let mut tampered = request(RequestState::Signed);
        tampered.submission.digest = [8; 32];
        assert_eq!(
            check(&tampered),
            Some("signature response does not match request")
        );
        let mut tampered = request(RequestState::Signed);
        tampered.project = Uuid::from_u128(4);
        assert_eq!(
            check(&tampered),
            Some("signature response does not match request")
        );
    }

    #[test]
    fn http_failures_are_distinguished_without_echoing_bodies() {
        use reqwest::StatusCode;
        assert!(rejection(StatusCode::UNAUTHORIZED).contains("credentials"));
        assert!(rejection(StatusCode::FORBIDDEN).contains("not permitted"));
        assert!(rejection(StatusCode::NOT_FOUND).contains("not found"));
        assert!(rejection(StatusCode::TOO_MANY_REQUESTS).contains("rate limit"));
        assert!(rejection(StatusCode::BAD_GATEWAY).contains("server error"));
        for status in [401, 403, 404, 409, 413, 422, 429, 500, 418] {
            let message = rejection(StatusCode::from_u16(status).unwrap());
            assert!(message.ends_with("no signature written"), "{status}");
        }
    }

    #[test]
    fn wait_defaults_and_bounds() {
        assert_eq!(wait_seconds(None), Ok(300));
        assert_eq!(wait_seconds(Some("1")), Ok(1));
        assert_eq!(wait_seconds(Some("420")), Ok(420));
        assert_eq!(wait_seconds(Some("604800")), Ok(604_800));
        for bad in ["0", "604801", "-5", "+5", "1.5", "", " 5", "five"] {
            assert!(wait_seconds(Some(bad)).is_err(), "{bad:?} accepted");
        }
    }
}
