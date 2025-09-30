pub fn add(left: u64, right: u64) -> u64 {
    left + right
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_works() {
        let result = add(2, 2);
        assert_eq!(result, 4);
    }
}

use std::collections::HashMap;
use std::path::PathBuf;
use tauri::Window;
use cynetmapper_outputs::PortState;
use cynetmapper_core::config::Config;
use cynetmapper_core::types::{IpAddr, Protocol};
use cynetmapper_probes::{ComprehensiveProbeResult, ProbeManager};

/// Common scanner API to be used by CLI and GUI
pub struct ScannerApi;

impl ScannerApi {
    // GUI methods
    pub async fn start_scan(config: crate::ScanConfig, state: &crate::AppState, window: Window) -> Result<String, String> {
        tracing::info!("scanner-api start_scan called with config: {:?}", config);

        // Avvia la scansione e ottieni l'ID
        let scan_id = state.start_scan(config.clone(), window.clone())
            .await
            .map_err(|e| e.to_string())?;

        // Canale per progressi
        let (progress_tx, mut progress_rx) = tokio::sync::mpsc::channel::<crate::ScanProgress>(100);

        {
            // Registra il canale nel contesto della scansione
            let mut scans = state.active_scans.lock().unwrap();
            if let Some(progress) = scans.get_mut(&scan_id) {
                progress.progress_tx = Some(progress_tx);
            }
        }

        // Task asincrono per inviare eventi di progresso alla GUI
        tokio::spawn(async move {
            while let Some(progress) = progress_rx.recv().await {
                if let Err(e) = window.emit("scan_progress", &progress) {
                    tracing::error!("Errore nell'invio evento scan_progress: {}", e);
                }
            }
        });

        Ok(scan_id)
    }

    pub async fn stop_scan(scan_id: String, state: &crate::AppState) -> Result<(), String> {
        let mut scans = state.active_scans.lock().unwrap();
        if let Some(progress) = scans.get_mut(&scan_id) {
            progress.status = crate::ScanStatus::Cancelled;
            Ok(())
        } else {
            Err("Scan not found".to_string())
        }
    }

    pub async fn get_scan_results(scan_id: String, state: &crate::AppState) -> Result<Option<Vec<crate::GuiHostInfo>>, String> {
        let results = state.scan_results.lock().unwrap();
        if let Some(scan_results) = results.get(&scan_id) {
            let gui_hosts = scan_results.hosts.iter().map(|host| {
                crate::GuiHostInfo {
                    address: host.address.to_string(),
                    hostname: host.hostnames.first().cloned(),
                    state: format!("{:?}", host.state),
                    ports: host.ports.iter().map(|port| {
                        crate::GuiPortInfo {
                            port: port.port,
                            protocol: format!("{:?}", port.protocol).to_lowercase(),
                            state: format!("{:?}", port.state),
                            service: port.service.as_ref().map(|s| s.name.clone()),
                            version: port.service.as_ref().and_then(|s| s.version.clone()),
                            banner: port.banner.clone(),
                            response_time: port.response_time,
                            confidence: Some(port.service.as_ref().map(|s| s.confidence).unwrap_or(0.0)),
                        }
                    }).collect(),
                    os_fingerprint: host.os_fingerprint.as_ref().map(|os| {
                        crate::GuiOsFingerprint {
                            family: os.family.clone(),
                            version: os.version.clone(),
                            device_type: os.device_type.clone(),
                            confidence: os.confidence,
                            details: {
                                let mut details = HashMap::new();
                                details.insert("family".to_string(), os.family.clone());
                                if let Some(version) = &os.version {
                                    details.insert("version".to_string(), version.clone());
                                }
                                details
                            },
                        }
                    }),
                    response_time: host.response_times.first().copied(),
                    last_seen: None,
                }
            }).collect();
            Ok(Some(gui_hosts))
        } else {
            Ok(None)
        }
    }

    // CLI methods
    pub async fn execute_discovery(targets: Vec<IpAddr>, config: &Config) -> Result<Vec<IpAddr>, String> {
        let probe_manager = ProbeManager::new(std::sync::Arc::new(config.clone()));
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

    pub async fn execute_scan(targets: Vec<IpAddr>, ports: Vec<u16>, protocol: Protocol, config: &Config) -> Result<Vec<ComprehensiveProbeResult>, String> {
        let probe_manager = ProbeManager::new(std::sync::Arc::new(config.clone()));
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
