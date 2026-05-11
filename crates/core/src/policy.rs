//! Shared scan policy: timing + rate-limit + evasion glued together.
//!
//! `ScanPolicy` is the single object the scanner (and `ProbeManager`) consult
//! before sending a probe.  It owns:
//!
//! - a [`TimingController`] (concurrency permit, fixed-rate token bucket,
//!   adaptive PPS pacer, RTT estimator, congestion detector),
//! - an [`EvasionManager`] for the application-layer evasion knobs
//!   (random delay, source-port randomization, random UDP payload, decoy
//!   addresses for the raw-socket path, ...),
//! - the resolved privilege state telling whether raw-socket evasion is
//!   actually usable on this host.
//!
//! `EvasionManager` is held by value (its public methods are now `&self` and
//! use `rand::thread_rng()` internally — see `evasion.rs`), so no extra lock
//! is needed for the hot path.  `TimingController` is already internally
//! `Arc`/`Mutex`-wrapped.

use std::sync::Arc;
use std::time::Duration;

use crate::config::{Config, ScanProfile};
use crate::error::{Error, Result};
use crate::evasion::{EvasionConfig, EvasionManager};
use crate::timing::{ProbeOutcome, TimingController};
use crate::types::IpAddr;

/// Permit held for the lifetime of a single probe. Returning it to the
/// `ScanPolicy`'s concurrency semaphore is automatic on drop.
pub struct ProbeSlot<'a> {
    _permit: tokio::sync::SemaphorePermit<'a>,
}

/// Result of the runtime privilege probe used to decide whether raw-socket
/// evasion (decoy / fragmentation / source-IP spoofing) can run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Privileges {
    /// We have the capability bits required to open raw sockets.
    Privileged,
    /// We do not.  Raw-socket evasion will be silently skipped (or hard-fail
    /// if the user requested `--privileged`).
    Unprivileged,
}

impl Privileges {
    pub fn is_privileged(self) -> bool {
        matches!(self, Privileges::Privileged)
    }
}

/// Top-level shared scan policy.
#[derive(Debug)]
pub struct ScanPolicy {
    timing: TimingController,
    evasion: EvasionManager,
    profile: ScanProfile,
    privileged: bool,
}

impl ScanPolicy {
    /// Build a policy from a [`Config`].
    ///
    /// The evasion sub-config is selected based on `config.scan.profile`; the
    /// timing controller is built unchanged.  Privilege detection is done at
    /// construction time so the rest of the scan can branch on
    /// [`Self::is_privileged`].
    pub fn from_config(config: &Config) -> Result<Arc<Self>> {
        let timing = TimingController::new(config)?;

        let evasion_config = match config.scan.profile {
            ScanProfile::Stealth => EvasionConfig::stealth_profile(),
            ScanProfile::Thorough => EvasionConfig::paranoid_profile(),
            ScanProfile::Aggressive => EvasionConfig::firewall_evasion_profile(),
            _ => EvasionConfig::default(),
        };
        let evasion = EvasionManager::new(evasion_config);

        let detected = detect_privileges().is_privileged();
        let privileged = match config.scan.use_raw_sockets {
            // Explicit opt-in but no capability: hard fail so stealth scans
            // are reproducible.
            Some(true) if !detected => {
                return Err(Error::Internal {
                    message: "raw sockets requested (--privileged) but the \
                              process lacks CAP_NET_RAW / root. Re-run with \
                              `sudo` or `setcap cap_net_raw+ep`."
                        .into(),
                });
            }
            Some(true) => true,
            Some(false) => false,
            None => detected, // auto-detect with silent fallback
        };

        if !privileged && Self::evasion_wants_raw(&evasion) {
            tracing::warn!(
                "evasion profile requests privileged techniques (decoy / \
                 fragmentation / source-IP spoofing / bad checksum) but the \
                 process is not privileged; falling back to application-layer \
                 evasion only"
            );
        }

        Ok(Arc::new(Self {
            timing,
            evasion,
            profile: config.scan.profile,
            privileged,
        }))
    }

    fn evasion_wants_raw(evasion: &EvasionManager) -> bool {
        let cfg = evasion.get_config();
        cfg.use_decoys || cfg.fragment_packets || cfg.spoof_source || cfg.bad_checksum
    }

    /// Acquire a concurrency slot.  Held for the lifetime of a single probe.
    pub async fn acquire_probe_slot(&self) -> Result<ProbeSlot<'_>> {
        let permit = self.timing.acquire_concurrency_permit().await?;
        Ok(ProbeSlot { _permit: permit })
    }

    /// Block until the rate-limit budget is available for one more probe.
    pub async fn wait_for_rate(&self) -> Result<()> {
        self.timing.wait_for_next_probe().await
    }

    /// Sleep for the evasion-configured random delay (zero if disabled).
    pub async fn pre_probe_delay(&self) {
        let delay = self.evasion.get_random_delay();
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
    }

    /// Notify the policy of a successful probe with its measured RTT.
    pub async fn record_success(&self, rtt: Duration) {
        self.timing.record_outcome(ProbeOutcome::Success { rtt }).await;
    }

    /// Notify the policy of a probe that timed out.
    pub async fn record_timeout(&self, attempted: Duration) {
        self.timing
            .record_outcome(ProbeOutcome::Timeout { attempted })
            .await;
    }

    /// Notify the policy of a non-timeout probe failure.
    pub async fn record_error(&self) {
        self.timing.record_outcome(ProbeOutcome::Error).await;
    }

    /// Random source port (None when the technique is disabled).
    pub fn random_source_port(&self) -> Option<u16> {
        self.evasion.get_random_source_port()
    }

    /// Random UDP payload (empty when the technique is disabled).
    pub fn random_udp_payload(&self) -> Vec<u8> {
        self.evasion.generate_random_payload()
    }

    /// Adaptive timeout for a probe, given a baseline.
    pub async fn adaptive_timeout(&self, base: Duration) -> Duration {
        self.timing.get_adaptive_timeout(base).await
    }

    /// Borrow the underlying timing controller for advanced callers.
    pub fn timing(&self) -> &TimingController {
        &self.timing
    }

    /// Borrow the evasion manager.  Used by the raw-socket path (Stage 4) to
    /// query decoys, fragment size, custom TTL, etc.
    pub fn evasion(&self) -> &EvasionManager {
        &self.evasion
    }

    /// Resolved scan profile.
    pub fn profile(&self) -> ScanProfile {
        self.profile
    }

    /// Whether raw-socket evasion is available on this host.
    pub fn is_privileged(&self) -> bool {
        self.privileged
    }

    /// True iff the evasion config requests at least one technique that
    /// requires raw sockets (decoy / fragmentation / source-IP spoofing /
    /// bad checksum).  The scanner uses this together with
    /// [`Self::is_privileged`] to decide whether to dispatch to the raw-socket
    /// probe.
    pub fn wants_privileged_evasion(&self) -> bool {
        let cfg = self.evasion.get_config();
        cfg.use_decoys || cfg.fragment_packets || cfg.spoof_source || cfg.bad_checksum
    }

    /// Decoys + real source, shuffled.  Returns `vec![real_source]` when
    /// decoys are disabled.
    pub fn decoy_addresses(&self, target: IpAddr, real_source: IpAddr) -> Vec<IpAddr> {
        self.evasion.get_decoy_addresses(target, real_source)
    }
}

/// Probe the running process for raw-socket capability.
///
/// Linux: looks for `CAP_NET_RAW` in the effective capability set via
/// `/proc/self/status`.  Fallback (other Unixes, or if `/proc` is unavailable):
/// checks `geteuid() == 0`.  Windows is currently always reported as
/// `Unprivileged` — raw sockets there require Npcap which is out of scope.
pub fn detect_privileges() -> Privileges {
    #[cfg(target_os = "linux")]
    {
        if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("CapEff:") {
                    if let Ok(caps) = u64::from_str_radix(rest.trim(), 16) {
                        const CAP_NET_RAW: u64 = 1 << 13;
                        if caps & CAP_NET_RAW != 0 {
                            return Privileges::Privileged;
                        }
                    }
                }
            }
        }
    }

    #[cfg(unix)]
    {
        // SAFETY: geteuid is always safe to call.
        if unsafe { libc::geteuid() } == 0 {
            return Privileges::Privileged;
        }
    }

    Privileges::Unprivileged
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    // Static assertion: ScanPolicy must be Send + Sync to be shared across tasks.
    const _: fn() = || {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<ScanPolicy>();
    };

    #[tokio::test]
    async fn from_config_default_constructs() {
        let config = Config::default();
        let policy = ScanPolicy::from_config(&config).unwrap();
        assert_eq!(policy.profile(), ScanProfile::Balanced);
        // privilege detection should never panic
        let _ = policy.is_privileged();
    }

    #[tokio::test]
    async fn stealth_profile_enables_evasion() {
        let mut config = Config::default();
        config.scan.profile = ScanProfile::Stealth;
        let policy = ScanPolicy::from_config(&config).unwrap();

        // Stealth profile enables source-port randomization
        let port = policy.random_source_port();
        assert!(port.is_some());
    }

    #[tokio::test]
    async fn default_profile_disables_evasion() {
        let config = Config::default();
        let policy = ScanPolicy::from_config(&config).unwrap();
        assert!(policy.random_source_port().is_none());
        assert!(policy.random_udp_payload().is_empty());
    }

    #[tokio::test]
    async fn acquire_probe_slot_is_concurrency_bounded() {
        // With max_concurrency = 2 we should only have 2 slots in flight.
        let mut config = Config::default();
        config.scan.max_concurrency = 2;
        let policy = ScanPolicy::from_config(&config).unwrap();

        let _slot1 = policy.acquire_probe_slot().await.unwrap();
        let _slot2 = policy.acquire_probe_slot().await.unwrap();

        // A third acquire must not complete immediately.
        let third = tokio::time::timeout(
            std::time::Duration::from_millis(50),
            policy.acquire_probe_slot(),
        )
        .await;
        assert!(third.is_err(), "third slot should have been blocked");
    }
}
