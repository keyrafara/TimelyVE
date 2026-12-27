//! Renews the certificate of the panel before it runs out, when it came from
//! the ACME account in the settings.

use serde::{Deserialize, Serialize};
use std::path::Path;
use std::process::Command;

use crate::enterprise::AcmeConfig;
use crate::system::TlsCertInfo;

const STATE_FILE: &str = "/etc/timely/acme-renewal.json";
const DAY: u64 = 86_400;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Renewal {
    /// Once a day is far from the limits of Let's Encrypt, also when the panel
    /// is restarted often.
    #[serde(default)]
    pub last_try: u64,
    /// Why the last try did not work.
    #[serde(default)]
    pub error: String,
    #[serde(default)]
    last_notice: u64,
}

pub fn state() -> Renewal {
    std::fs::read_to_string(STATE_FILE).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}

fn save(state: &Renewal) {
    let _lock = crate::state::lock();
    if let Err(e) = crate::state::save_json(STATE_FILE, state) {
        eprintln!("{STATE_FILE}: {e}");
    }
}

/// `Dec 27 04:00:00 2026 GMT`, as openssl writes it.
fn unix(date: &str) -> Option<u64> {
    let out = Command::new("date").args(["-u", "+%s", "-d", date]).output().ok().filter(|_| date.contains("GMT"))?;
    String::from_utf8_lossy(&out.stdout).trim().parse().ok()
}

/// Whether the certificate in use was ordered with these settings. Another one,
/// of the administrator or made by the installer, is left alone.
fn is_ours(cfg: &AcmeConfig, cert: &TlsCertInfo, ordered: bool) -> bool {
    let domain = cfg.domain.trim();
    cfg.enabled && !domain.is_empty() && cfg.email.contains('@') && ordered && cert.present && cert.subject != cert.issuer
        && cert.san.iter().any(|s| s.strip_prefix("DNS:").is_some_and(|d| d.eq_ignore_ascii_case(domain)))
}

/// 30 days before the end, or in the last third for one that is shorter.
fn is_due(from: u64, to: u64, now: u64, last_try: u64) -> bool {
    to.saturating_sub(now) < (30 * DAY).min(to.saturating_sub(from) / 3) && now.saturating_sub(last_try) >= DAY - 1800
}

/// Tell again after a week, and every day in the last one.
fn is_to_tell(to: u64, now: u64, last_notice: u64) -> bool {
    now.saturating_sub(last_notice) >= if to.saturating_sub(now) < 7 * DAY { DAY - 1800 } else { 7 * DAY }
}

/// One look. Says what came of a renewal, if one was due.
async fn check(now: u64) -> Option<Result<String, String>> {
    let (cfg, cert) = tokio::task::spawn_blocking(|| (crate::enterprise::get_acme_config(), crate::system::get_tls_cert_info())).await.ok()?;
    let ordered = Path::new("/etc/letsencrypt/live").join(cfg.domain.trim().trim_start_matches("*.")).is_dir();
    let mut st = state();
    if !is_ours(&cfg, &cert, ordered) {
        return None;
    }
    let (from, to) = (unix(&cert.not_before)?, unix(&cert.not_after)?);
    if !is_due(from, to, now, st.last_try) {
        return None;
    }
    st.last_try = now;
    save(&st);
    let res = crate::enterprise::renew_acme_cert().await;
    match &res {
        Ok(_) => st = Renewal { last_try: now, ..Default::default() },
        Err(e) => {
            st.error = e.chars().take(600).collect();
            if is_to_tell(to, now, st.last_notice) {
                st.last_notice = now;
                let left = to.saturating_sub(now) / DAY;
                let _ = crate::system::dispatch_alert(
                    "certificate",
                    if left < 7 { "critical" } else { "warning" },
                    &format!("certificate:{}", now / DAY),
                    "The HTTPS certificate could not be renewed",
                    &format!("The certificate for {} runs out in {left} days. TimelyVE tries again every day. {}", cfg.domain.trim(), st.error),
                )
                .await;
            }
        }
    }
    save(&st);
    Some(res)
}

pub async fn watch(done: impl AsyncFn(&Result<String, String>)) {
    // Not in the middle of the start of the host.
    tokio::time::sleep(std::time::Duration::from_secs(300)).await;
    loop {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
        if let Some(res) = check(now).await {
            done(&res).await;
        }
        tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renews_in_time_and_once_a_day() {
        let (from, to) = (1000 * DAY, 1090 * DAY);
        assert!(!is_due(from, to, 1059 * DAY, 0), "31 days left");
        assert!(is_due(from, to, 1060 * DAY + 1, 0));
        assert!(!is_due(from, to, 1061 * DAY, 1060 * DAY + 3600), "tried 23 hours ago");
        assert!(is_due(from, to, 1061 * DAY, 1060 * DAY));
        assert!(is_due(from, to, 1200 * DAY, 0), "ran out already");
        // Shorter ones are not renewed all the time.
        assert!(!is_due(from, from + 45 * DAY, from + 20 * DAY, 0) && is_due(from, from + 45 * DAY, from + 31 * DAY, 0));
    }

    #[test]
    fn a_failure_is_not_told_every_time() {
        let to = 1090 * DAY;
        assert!(is_to_tell(to, 1060 * DAY, 0));
        assert!(!is_to_tell(to, 1062 * DAY, 1060 * DAY) && is_to_tell(to, 1067 * DAY, 1060 * DAY));
        assert!(is_to_tell(to, 1085 * DAY, 1084 * DAY));
    }

    #[test]
    fn only_the_certificate_that_was_ordered_here() {
        let cfg = AcmeConfig { domain: "pve.example.com".into(), email: "a@example.com".into(), enabled: true, ..Default::default() };
        let cert = |san: &str, issuer: &str| TlsCertInfo {
            present: true, subject: "CN = pve.example.com".into(), issuer: issuer.into(), not_before: String::new(), not_after: String::new(),
            san: vec![san.into()], sha256: String::new(),
        };
        assert!(is_ours(&cfg, &cert("DNS:pve.example.com", "CN = R3"), true));
        assert!(!is_ours(&cfg, &cert("DNS:pve.example.com", "CN = R3"), false), "certbot does not know it");
        assert!(!is_ours(&cfg, &cert("DNS:pve.example.com", "CN = pve.example.com"), true), "signed by itself");
        assert!(!is_ours(&cfg, &cert("DNS:other.example.com", "CN = R3"), true));
        assert!(!is_ours(&AcmeConfig { enabled: false, ..cfg.clone() }, &cert("DNS:pve.example.com", "CN = R3"), true));
        assert_eq!(unix("Jan  2 00:00:00 1970 GMT"), Some(86_400));
        assert_eq!(unix("-"), None);
    }
}
