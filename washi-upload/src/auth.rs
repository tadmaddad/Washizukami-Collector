//! Credential resolution and S3 client construction.
//!
//! Order: the SDK's standard chain (environment, shared config/credentials
//! files incl. `--profile`, SSO, process, container/IMDS roles); only if that
//! yields nothing, prompt for keys. Prompted secrets live in memory only and
//! are never printed, logged or saved.

use anyhow::{Context, Result, bail};
use aws_config::BehaviorVersion;
use aws_credential_types::Credentials;
use aws_credential_types::provider::ProvideCredentials;
use aws_sdk_s3::Client;
use aws_sdk_s3::config::retry::RetryConfig;
use aws_sdk_s3::config::timeout::TimeoutConfig;
use aws_sdk_s3::config::{Region, RequestChecksumCalculation, ResponseChecksumValidation};
use std::io::{BufRead, Write};
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthKind {
    StandardChain,
    Interactive,
}

impl AuthKind {
    pub fn as_str(self) -> &'static str {
        match self {
            AuthKind::StandardChain => "standard_chain",
            AuthKind::Interactive => "interactive",
        }
    }
}

pub struct Resolved {
    pub client: Client,
    pub kind: AuthKind,
}

pub async fn resolve(
    region: &str,
    profile: Option<&str>,
    endpoint: Option<&str>,
) -> Result<Resolved> {
    let mut loader = aws_config::defaults(BehaviorVersion::latest())
        // An explicit region beats AWS_REGION / profile settings.
        .region(Region::new(region.to_owned()));
    if let Some(p) = profile {
        loader = loader.profile_name(p);
    }
    let sdk = loader.load().await;

    let chain_ok = match sdk.credentials_provider() {
        Some(p) => p.provide_credentials().await.is_ok(),
        None => false,
    };

    let mut b = aws_sdk_s3::config::Builder::from(&sdk)
        // We attach SHA-256 checksums ourselves; don't add CRC32 on top.
        .request_checksum_calculation(RequestChecksumCalculation::WhenRequired)
        .response_checksum_validation(ResponseChecksumValidation::WhenRequired)
        // Retries are done by washi-upload (s3::with_retry) so the policy is
        // explicit and visible in upload.log.
        .retry_config(RetryConfig::disabled())
        .timeout_config(
            TimeoutConfig::builder()
                .connect_timeout(Duration::from_secs(10))
                .operation_attempt_timeout(Duration::from_secs(120))
                .build(),
        );
    if let Some(ep) = endpoint {
        b = b.endpoint_url(ep).force_path_style(true);
    }

    let kind = if chain_ok {
        AuthKind::StandardChain
    } else {
        eprintln!();
        eprintln!("  No AWS credentials found in the standard chain (environment, profile, role).");
        eprintln!(
            "  Enter credentials for this run. They are kept in memory only and never saved."
        );
        let creds = prompt_credentials()?;
        b = b.credentials_provider(creds);
        AuthKind::Interactive
    };

    Ok(Resolved {
        client: Client::from_conf(b.build()),
        kind,
    })
}

fn prompt_credentials() -> Result<Credentials> {
    eprint!("  Access key ID: ");
    std::io::stderr().flush().ok();
    let mut akid = String::new();
    std::io::stdin()
        .lock()
        .read_line(&mut akid)
        .context("cannot read access key ID")?;
    let akid = akid.trim().to_owned();
    if akid.is_empty() {
        bail!("no access key ID entered");
    }
    let secret = rpassword::prompt_password("  Secret access key (hidden): ")
        .context("cannot read secret access key")?;
    let secret = secret.trim().to_owned();
    if secret.is_empty() {
        bail!("no secret access key entered");
    }
    let token =
        rpassword::prompt_password("  Session token (hidden, optional - press Enter to skip): ")
            .context("cannot read session token")?;
    let token = token.trim();
    let token = (!token.is_empty()).then(|| token.to_owned());
    Ok(Credentials::new(
        akid,
        secret,
        token,
        None,
        "washi-upload-interactive",
    ))
}
