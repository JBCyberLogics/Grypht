pub mod gan_manager;
pub mod adversarial_validator;
pub mod gap_reporter;

use grypht_bus::message::Message;
use tokio::sync::mpsc;

use crate::config::HunterGanConfig;
use crate::error::HunterError;
use gan_manager::{GanManager, GanStatus, TrainingResult};

pub struct PredictiveGan {
    config: HunterGanConfig,
    bus_tx: Option<mpsc::Sender<Message>>,
    manager: GanManager,
}

impl PredictiveGan {
    pub fn new(config: HunterGanConfig, bus_tx: Option<mpsc::Sender<Message>>) -> Self {
        PredictiveGan {
            manager: GanManager::new(&config),
            config,
            bus_tx,
        }
    }

    pub fn should_train(&self) -> bool {
        self.manager.should_train()
    }

    pub fn train_cycle(&mut self) -> Result<TrainingResult, HunterError> {
        self.manager.train_cycle()
    }

    pub async fn wait_for_idle(&self) {
        loop {
            if self.manager.should_train() {
                return;
            }
            tokio::time::sleep(tokio::time::Duration::from_secs(10)).await;
        }
    }

    pub fn get_status(&self) -> GanStatus {
        self.manager.get_status()
    }
}
