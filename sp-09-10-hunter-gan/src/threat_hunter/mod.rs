pub mod local_scanner;
pub mod remediation_actions;
pub mod report_compiler;
pub mod siem_connector;
pub mod yara_generator;

use grypht_bus::message::Message;
use tokio::sync::mpsc;

use crate::config::HunterGanConfig;
use crate::error::HunterError;
use local_scanner::LocalScanner;
use remediation_actions::RemediationActions;
use report_compiler::{ReportCompiler, ThreatReport};
use siem_connector::SiemConnector;
use yara_generator::YaraGenerator;

pub struct ThreatHunter {
    config: HunterGanConfig,
    #[allow(dead_code)]
    bus_tx: Option<mpsc::Sender<Message>>,
    yara_gen: YaraGenerator,
    scanner: LocalScanner,
    siem: SiemConnector,
    reporter: ReportCompiler,
    #[allow(dead_code)]
    remediator: RemediationActions,
}

impl ThreatHunter {
    pub fn new(config: HunterGanConfig, bus_tx: Option<mpsc::Sender<Message>>) -> Self {
        let scan_threads = config.local_scan_threads;
        ThreatHunter {
            yara_gen: YaraGenerator::new(&config),
            scanner: LocalScanner::new(scan_threads),
            siem: SiemConnector::new(),
            reporter: ReportCompiler::new(),
            remediator: RemediationActions::new(),
            config,
            bus_tx,
        }
    }

    pub async fn hunt(&self, containment_event: &str) -> Result<ThreatReport, HunterError> {
        let yara_rules = self.yara_gen.generate_from_payload(containment_event)?;
        let scan_results = self.scanner.scan(&yara_rules, &["/", "/tmp"])?;
        let correlated = self.siem.query_all("")?;
        let report = self
            .reporter
            .compile("threat_id", &[], &scan_results, &correlated);
        Ok(report)
    }

    pub fn add_connection(
        &mut self,
        conn: crate::config::SiemConnection,
    ) -> Result<(), HunterError> {
        self.siem.add_connection(conn)
    }

    pub fn spawn_hunt(
        &self,
        containment_event: String,
    ) -> tokio::task::JoinHandle<Result<ThreatReport, HunterError>> {
        let this = ThreatHunter {
            config: self.config.clone(),
            bus_tx: self.bus_tx.clone(),
            yara_gen: YaraGenerator::new(&self.config),
            scanner: LocalScanner::new(self.config.local_scan_threads),
            siem: SiemConnector::new(),
            reporter: ReportCompiler::new(),
            remediator: RemediationActions::new(),
        };
        tokio::spawn(async move { this.hunt(&containment_event).await })
    }
}
