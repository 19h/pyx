//! Automatic certificate provisioning via ACME HTTP-01 challenges.

use crate::config::{Config, LetsEncryptConfig, OnOff};
use crate::routing::split_host;
use crate::tls::TlsManager;
use dashmap::DashMap;
use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, ChallengeType, Identifier, LetsEncrypt,
    NewAccount, NewOrder, Order, OrderStatus, RetryPolicy,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::time::sleep;
use tracing::{error, info, warn};
use x509_parser::prelude::{FromDer, X509Certificate};

const ACCOUNT_FILE: &str = "account.json";
/// Doubles with each failure. Let's Encrypt allows five failures per host and hour.
const FIRST_RETRY: Duration = Duration::from_secs(10 * 60);

#[derive(Debug, Clone)]
struct AcmeDomain {
    hostname: String,
    cert_path: PathBuf,
    key_path: PathBuf,
}

/// Where a certificate on disk comes from
#[derive(Debug, PartialEq, Eq)]
enum Origin {
    /// Issued to pyx by the configured CA
    Ours,
    /// Issued to pyx by another CA, such as the staging environment
    OtherCa,
    /// Put there by someone else
    Foreign,
}

impl AcmeDomain {
    /// Records which CA the certificate file came from
    fn marker_path(&self) -> PathBuf {
        let mut path = self.cert_path.clone().into_os_string();
        path.push(".acme");
        path.into()
    }
}

/// Runtime ACME manager shared with request handling for HTTP-01 responses.
pub struct AcmeManager {
    config: LetsEncryptConfig,
    domains: Vec<AcmeDomain>,
    challenges: DashMap<String, String>,
    tls_manager: Arc<TlsManager>,
}

impl AcmeManager {
    pub fn from_config(config: &Config, tls_manager: Arc<TlsManager>) -> Option<Arc<Self>> {
        if !config.letsencrypt.enabled.is_on() {
            return None;
        }

        let mut domains = Vec::new();
        for (host_name, host_config) in &config.hosts {
            let Some(ssl) = host_config.listen.as_ref().and_then(|l| l.ssl.clone()) else {
                continue;
            };
            if !ssl.letsencrypt.is_on() {
                continue;
            }

            let (hostname, _) = split_host(host_name);
            let domain_dir = config
                .letsencrypt
                .cache_dir
                .join("live")
                .join(sanitize_domain(&hostname));
            let cert_path = ssl
                .certificate_file
                .unwrap_or_else(|| domain_dir.join("fullchain.pem"));
            let key_path = ssl
                .key_file
                .unwrap_or_else(|| domain_dir.join("privkey.pem"));

            // One certificate serves all ports of a host
            if domains.iter().any(|d: &AcmeDomain| d.cert_path == cert_path) {
                continue;
            }
            domains.push(AcmeDomain {
                hostname,
                cert_path,
                key_path,
            });
        }

        if domains.is_empty() {
            warn!("letsencrypt.enabled is ON but no hosts have ssl.letsencrypt: ON");
            return None;
        }

        Some(Arc::new(Self {
            config: config.letsencrypt.clone(),
            domains,
            challenges: DashMap::new(),
            tls_manager,
        }))
    }

    pub fn challenge_response(&self, path: &str) -> Option<String> {
        let token = path.strip_prefix("/.well-known/acme-challenge/")?;
        if token.is_empty() || token.contains('/') {
            return None;
        }
        self.challenges.get(token).map(|value| value.clone())
    }

    pub fn load_cached_certificates(&self) {
        for domain in &self.domains {
            if domain.cert_path.exists() && domain.key_path.exists() {
                if let Err(err) = self.tls_manager.load_cert(
                    &domain.hostname,
                    &domain.cert_path,
                    &domain.key_path,
                ) {
                    warn!(
                        "Failed to load cached Let's Encrypt certificate for {}: {}",
                        domain.hostname, err
                    );
                }
            }
        }
    }

    pub fn start(self: Arc<Self>) {
        tokio::spawn(async move {
            if !self.config.terms_of_service_agreed.is_on() {
                warn!(
                    "Let's Encrypt provisioning disabled: set letsencrypt.terms-of-service-agreed: ON"
                );
                return;
            }

            let interval = Duration::from_secs(self.config.check_interval_seconds.max(60));
            let mut retry = FIRST_RETRY;
            loop {
                if self.renew_due_certificates().await {
                    retry = FIRST_RETRY;
                    sleep(interval).await;
                } else {
                    let delay = retry.min(interval);
                    info!("Trying Let's Encrypt again in {} s", delay.as_secs());
                    sleep(delay).await;
                    retry = retry.saturating_mul(2);
                }
            }
        });
    }

    /// Returns whether all certificates are in order.
    async fn renew_due_certificates(&self) -> bool {
        let due: Vec<_> = self.domains.iter().filter(|d| self.needs_renewal(d)).collect();
        if due.is_empty() {
            return true;
        }

        let account = match self.load_or_create_account().await {
            Ok(account) => account,
            Err(err) => {
                error!("Let's Encrypt account setup failed: {}", err);
                return false;
            }
        };

        let mut complete = true;
        for domain in due {
            match self.obtain_certificate(&account, domain).await {
                Ok(()) => info!("Let's Encrypt certificate ready for {}", domain.hostname),
                Err(err) => {
                    complete = false;
                    warn!(
                        "Let's Encrypt certificate provisioning failed for {}: {}",
                        domain.hostname, err
                    );
                }
            }
        }
        complete
    }

    /// Account file for the configured CA. An account is only valid at the CA that created it.
    fn account_path(&self) -> PathBuf {
        let default = self.config.cache_dir.join(ACCOUNT_FILE);
        let directory = self.directory_url();
        let stored = fs::read(&default)
            .ok()
            .and_then(|json| serde_json::from_slice::<serde_json::Value>(&json).ok())
            .and_then(|json| Some(json.get("directory")?.as_str()?.to_string()));
        match stored {
            Some(stored) if stored != directory => self
                .config
                .cache_dir
                .join(format!("account-{}.json", sanitize_domain(&directory))),
            _ => default,
        }
    }

    async fn load_or_create_account(&self) -> anyhow::Result<Account> {
        fs::create_dir_all(&self.config.cache_dir)?;
        let account_path = self.account_path();

        if account_path.exists() {
            // Older versions created this file with default permissions.
            restrict_permissions(&account_path)?;
            let content = fs::read_to_string(&account_path)?;
            let credentials: AccountCredentials = serde_json::from_str(&content)?;
            return Ok(Account::builder()?.from_credentials(credentials).await?);
        }

        let contacts = self
            .config
            .contact
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>();
        let directory_url = self.directory_url();
        let (account, credentials) = Account::builder()?
            .create(
                &NewAccount {
                    contact: &contacts,
                    terms_of_service_agreed: true,
                    only_return_existing: false,
                },
                directory_url,
                None,
            )
            .await?;

        write_private(
            &account_path,
            serde_json::to_string_pretty(&credentials)?.as_bytes(),
        )?;
        Ok(account)
    }

    async fn obtain_certificate(
        &self,
        account: &Account,
        domain: &AcmeDomain,
    ) -> anyhow::Result<()> {
        let identifiers = [Identifier::Dns(domain.hostname.clone())];
        let mut order = account.new_order(&NewOrder::new(&identifiers)).await?;

        let mut active_tokens = Vec::new();
        let status = self.complete_challenges(&mut order, &mut active_tokens).await;
        for token in &active_tokens {
            self.challenges.remove(token);
        }
        let status = status?;
        if status != OrderStatus::Ready {
            anyhow::bail!("unexpected order status: {:?}", status);
        }

        let private_key_pem = order.finalize().await?;
        let cert_chain_pem = order.poll_certificate(&RetryPolicy::default()).await?;

        if let Some(parent) = domain.cert_path.parent() {
            fs::create_dir_all(parent)?;
        }
        if let Some(parent) = domain.key_path.parent() {
            fs::create_dir_all(parent)?;
        }

        // First, so that a crash in between cannot make the certificate look foreign
        fs::write(domain.marker_path(), self.directory_url())?;
        write_private(&domain.key_path, private_key_pem.as_bytes())?;
        write_private(&domain.cert_path, cert_chain_pem.as_bytes())?;
        self.tls_manager
            .load_cert_pem(&domain.hostname, &cert_chain_pem, &private_key_pem)?;

        Ok(())
    }

    /// Answer the challenges of an order and wait for the CA to check them
    async fn complete_challenges(
        &self,
        order: &mut Order,
        active_tokens: &mut Vec<String>,
    ) -> anyhow::Result<OrderStatus> {
        let mut authorizations = order.authorizations();
        while let Some(result) = authorizations.next().await {
            let mut authz = result?;
            match authz.status {
                AuthorizationStatus::Valid => continue,
                AuthorizationStatus::Pending => {}
                status => anyhow::bail!("unexpected authorization status: {:?}", status),
            }

            let mut challenge = authz
                .challenge(ChallengeType::Http01)
                .ok_or_else(|| anyhow::anyhow!("no HTTP-01 challenge offered"))?;
            let token = challenge.token.clone();
            let key_authorization = challenge.key_authorization().as_str().to_string();
            self.challenges.insert(token.clone(), key_authorization);
            active_tokens.push(token);

            challenge.set_ready().await?;
        }
        Ok(order.poll_ready(&RetryPolicy::default()).await?)
    }

    fn origin(&self, domain: &AcmeDomain) -> anyhow::Result<Origin> {
        let directory = self.directory_url();
        if let Ok(marker) = fs::read_to_string(domain.marker_path()) {
            return Ok(if marker.trim() == directory { Origin::Ours } else { Origin::OtherCa });
        }
        // Older versions left no marker
        let issuer = with_certificate(&domain.cert_path, |cert| cert.issuer().to_string())?;
        let staging = directory == LetsEncrypt::Staging.url();
        Ok(if !issuer.contains("Let's Encrypt") {
            Origin::Foreign
        } else if issuer.contains("STAGING") == staging {
            Origin::Ours
        } else {
            Origin::OtherCa
        })
    }

    fn needs_renewal(&self, domain: &AcmeDomain) -> bool {
        if !domain.cert_path.exists() || !domain.key_path.exists() {
            return true;
        }

        // Files in the cache directory always belong to pyx
        let own_file = domain.cert_path.starts_with(&self.config.cache_dir);
        match self.origin(domain) {
            Ok(Origin::Ours) => {}
            Ok(Origin::OtherCa) => return true,
            Ok(Origin::Foreign) if own_file => {}
            Err(_) if own_file => return true,
            Ok(Origin::Foreign) | Err(_) => {
                warn!(
                    "{:?} was not issued by Let's Encrypt and will not be replaced; \
                     delete it to get a certificate for {}",
                    domain.cert_path, domain.hostname
                );
                return false;
            }
        }

        match certificate_not_after(&domain.cert_path) {
            Ok(not_after) => {
                let renew_before =
                    Duration::from_secs(self.config.renew_before_days.saturating_mul(86_400));
                let threshold = SystemTime::now() + renew_before;
                not_after <= threshold
            }
            Err(err) => {
                warn!(
                    "Could not read certificate expiry for {}: {}",
                    domain.hostname, err
                );
                true
            }
        }
    }

    fn directory_url(&self) -> String {
        if let Some(url) = &self.config.directory_url {
            return url.clone();
        }
        if self.config.staging == OnOff::On {
            LetsEncrypt::Staging.url().to_string()
        } else {
            LetsEncrypt::Production.url().to_string()
        }
    }
}

/// Replace `path` atomically with a file only the owner can read.
fn write_private(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    use std::io::Write;

    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(format!(".{}.tmp", std::process::id()));
    let tmp = path.with_file_name(name);
    // Leftover from a crash; create_new below refuses to reuse a file or follow a link.
    let _ = fs::remove_file(&tmp);

    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);

    let result = options
        .open(&tmp)
        .and_then(|mut file| {
            file.write_all(contents)?;
            file.sync_all()
        })
        .and_then(|()| fs::rename(&tmp, path));
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

fn restrict_permissions(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
    Ok(())
}

fn with_certificate<T>(path: &Path, f: impl FnOnce(&X509Certificate) -> T) -> anyhow::Result<T> {
    let certs = crate::tls::parse_certs(&fs::read(path)?)?;
    let (_, parsed) = X509Certificate::from_der(certs[0].as_ref())
        .map_err(|err| anyhow::anyhow!("failed to parse certificate: {}", err))?;
    Ok(f(&parsed))
}

fn certificate_not_after(path: &Path) -> anyhow::Result<SystemTime> {
    let ts = with_certificate(path, |cert| cert.validity().not_after.timestamp())?;
    if ts < 0 {
        anyhow::bail!("certificate expiry is before UNIX epoch");
    }
    Ok(UNIX_EPOCH + Duration::from_secs(ts as u64))
}

fn sanitize_domain(domain: &str) -> String {
    domain
        .chars()
        .map(|ch| match ch {
            'a'..='z' | 'A'..='Z' | '0'..='9' | '.' | '-' => ch,
            _ => '_',
        })
        .collect()
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn private_files_are_owner_only_even_when_replacing_open_ones() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("key.pem");
        fs::write(&path, "old").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();

        write_private(&path, b"new").unwrap();

        assert_eq!(fs::read(&path).unwrap(), b"new");
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1, "temporary file left behind");
    }
}
