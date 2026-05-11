//! Shared scanning helpers used by both the CLI and the GUI.
//!
//! This crate intentionally has no UI-framework dependencies (no Tauri, no clap)
//! so it can be reused by any front-end on top of `cynetmapper-core` +
//! `cynetmapper-probes`.

use std::sync::Arc;

use cynetmapper_core::{
    config::Config,
    policy::ScanPolicy,
    types::{IpAddr, Protocol},
};
use cynetmapper_probes::{ComprehensiveProbeResult, ProbeManager};

/// Stateless facade exposing the scan operations shared between CLI and GUI.
pub struct ScannerApi;

impl ScannerApi {
    /// Run host discovery against the provided targets and return the ones
    /// that responded.
    pub async fn execute_discovery(
        targets: Vec<IpAddr>,
        config: &Config,
    ) -> Result<Vec<IpAddr>, String> {
        let config_arc = Arc::new(config.clone());
        let policy = ScanPolicy::from_config(config).map_err(|e| e.to_string())?;
        let mut probe_manager =
            ProbeManager::with_policy(config_arc, policy).map_err(|e| e.to_string())?;

        let mut discovered_hosts = Vec::new();
        for target in targets {
            match probe_manager.discover_host(target).await {
                Ok(result) => {
                    if result.is_reachable() {
                        discovered_hosts.push(target);
                    }
                }
                Err(e) => {
                    tracing::warn!("Discovery failed for {}: {}", target, e);
                }
            }
        }
        Ok(discovered_hosts)
    }

    /// Probe the cartesian product of `targets` × `ports` over `protocol`.
    pub async fn execute_scan(
        targets: Vec<IpAddr>,
        ports: Vec<u16>,
        protocol: Protocol,
        config: &Config,
    ) -> Result<Vec<ComprehensiveProbeResult>, String> {
        let config_arc = Arc::new(config.clone());
        let policy = ScanPolicy::from_config(config).map_err(|e| e.to_string())?;
        let mut probe_manager =
            ProbeManager::with_policy(config_arc, policy).map_err(|e| e.to_string())?;

        let mut results = Vec::new();
        for target in targets {
            for port in &ports {
                match probe_manager.scan_port(target, *port, protocol).await {
                    Ok(result) => results.push(result),
                    Err(e) => {
                        tracing::warn!("Scan failed for {}:{}: {}", target, port, e);
                    }
                }
            }
        }
        Ok(results)
    }
}
