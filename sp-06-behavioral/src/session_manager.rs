use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};

use chrono::{DateTime, Utc};
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use tracing::info;

use crate::error::BehavioralError;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum SessionEventType {
    ProcessStarted,
    ProcessExited,
    Syscall { number: u64 },
    FileAccess { path: String },
    NetworkConnection { remote_addr: String },
    Anomaly { score: f64, description: String },
    PatternMatch { pattern_name: String, score: f64 },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionEvent {
    pub timestamp: DateTime<Utc>,
    pub event_type: SessionEventType,
}

impl SessionEvent {
    pub fn new(event_type: SessionEventType) -> Self {
        SessionEvent {
            timestamp: Utc::now(),
            event_type,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessSession {
    pub pid: u32,
    pub name: String,
    pub start_time: DateTime<Utc>,
    pub end_time: Option<DateTime<Utc>>,
    pub events: Vec<SessionEvent>,
    pub metadata: HashMap<String, String>,
    pub total_events: u64,
    pub peak_risk_score: f64,
}

impl ProcessSession {
    pub fn new(pid: u32, name: &str) -> Self {
        ProcessSession {
            pid,
            name: name.to_string(),
            start_time: Utc::now(),
            end_time: None,
            events: Vec::new(),
            metadata: HashMap::new(),
            total_events: 0,
            peak_risk_score: 0.0,
        }
    }

    pub fn is_active(&self) -> bool {
        self.end_time.is_none()
    }

    pub fn duration(&self) -> Option<chrono::Duration> {
        if let Some(end) = self.end_time {
            Some(end - self.start_time)
        } else {
            Some(Utc::now() - self.start_time)
        }
    }

    pub fn add_event(&mut self, event: SessionEvent) {
        if let SessionEventType::Anomaly { score, .. } = &event.event_type {
            if *score > self.peak_risk_score {
                self.peak_risk_score = *score;
            }
        }
        self.total_events += 1;
        self.events.push(event);
    }

    pub fn close(&mut self) {
        self.end_time = Some(Utc::now());
        self.add_event(SessionEvent::new(SessionEventType::ProcessExited));
    }
}

pub struct SessionManager {
    sessions: DashMap<u32, ProcessSession>,
    event_count: AtomicU64,
    max_events_per_session: usize,
    max_sessions: usize,
}

impl SessionManager {
    pub fn new(max_sessions: usize, max_events_per_session: usize) -> Self {
        SessionManager {
            sessions: DashMap::new(),
            event_count: AtomicU64::new(0),
            max_events_per_session,
            max_sessions,
        }
    }

    pub fn start_session(&self, pid: u32, name: &str) -> Result<(), BehavioralError> {
        if self.sessions.len() >= self.max_sessions {
            self.prune_closed();
        }
        if self.sessions.len() >= self.max_sessions {
            return Err(BehavioralError::MonitorInitFailed(
                "Max sessions reached".into(),
            ));
        }
        if self.sessions.contains_key(&pid) {
            return Ok(());
        }

        let session = ProcessSession::new(pid, name);
        info!("Session started: pid={} name={}", pid, name);
        self.sessions.insert(pid, session);
        Ok(())
    }

    pub fn close_session(&self, pid: u32) -> Result<(), BehavioralError> {
        if let Some(mut entry) = self.sessions.get_mut(&pid) {
            entry.close();
            info!("Session closed: pid={} name={}", pid, entry.name);
            Ok(())
        } else {
            Err(BehavioralError::SessionNotFound(pid))
        }
    }

    pub fn record_event(&self, pid: u32, event: SessionEvent) -> Result<(), BehavioralError> {
        if let Some(mut entry) = self.sessions.get_mut(&pid) {
            if entry.events.len() >= self.max_events_per_session {
                entry.events.remove(0);
            }
            entry.add_event(event);
            self.event_count.fetch_add(1, Ordering::Relaxed);
            Ok(())
        } else {
            Err(BehavioralError::SessionNotFound(pid))
        }
    }

    pub fn get_session(&self, pid: u32) -> Option<ProcessSession> {
        self.sessions.get(&pid).map(|s| s.clone())
    }

    pub fn active_sessions(&self) -> Vec<ProcessSession> {
        self.sessions
            .iter()
            .filter(|s| s.is_active())
            .map(|s| s.clone())
            .collect()
    }

    pub fn all_sessions(&self) -> Vec<ProcessSession> {
        self.sessions.iter().map(|s| s.clone()).collect()
    }

    pub fn session_count(&self) -> usize {
        self.sessions.len()
    }

    pub fn total_events(&self) -> u64 {
        self.event_count.load(Ordering::Relaxed)
    }

    pub fn prune_closed(&self) {
        let closed: Vec<u32> = self
            .sessions
            .iter()
            .filter(|s| !s.is_active())
            .map(|s| s.pid)
            .collect();
        for pid in &closed {
            self.sessions.remove(pid);
            info!("Pruned closed session: pid={}", pid);
        }
    }

    pub fn prune_older_than(&self, cutoff: DateTime<Utc>) {
        let old: Vec<u32> = self
            .sessions
            .iter()
            .filter(|s| s.end_time.map_or(false, |t| t < cutoff))
            .map(|s| s.pid)
            .collect();
        for pid in &old {
            self.sessions.remove(pid);
            info!("Pruned old session: pid={}", pid);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_start_and_close_session() {
        let mgr = SessionManager::new(100, 1000);
        mgr.start_session(1001, "test_proc").unwrap();
        assert_eq!(mgr.session_count(), 1);
        assert!(mgr.get_session(1001).unwrap().is_active());
        mgr.close_session(1001).unwrap();
        assert!(!mgr.get_session(1001).unwrap().is_active());
    }

    #[test]
    fn test_duplicate_start_is_noop() {
        let mgr = SessionManager::new(100, 1000);
        mgr.start_session(1, "p").unwrap();
        mgr.start_session(1, "p").unwrap();
        assert_eq!(mgr.session_count(), 1);
    }

    #[test]
    fn test_close_nonexistent_session() {
        let mgr = SessionManager::new(100, 1000);
        let result = mgr.close_session(999);
        assert!(matches!(result, Err(BehavioralError::SessionNotFound(999))));
    }

    #[test]
    fn test_record_event() {
        let mgr = SessionManager::new(100, 1000);
        mgr.start_session(2001, "event_test").unwrap();
        let event = SessionEvent::new(SessionEventType::ProcessStarted);
        mgr.record_event(2001, event).unwrap();
        let session = mgr.get_session(2001).unwrap();
        assert_eq!(session.events.len(), 1);
        assert_eq!(session.total_events, 1);
    }

    #[test]
    fn test_event_capping() {
        let mgr = SessionManager::new(100, 3);
        mgr.start_session(3001, "capped").unwrap();
        for _ in 0..5 {
            let event = SessionEvent::new(SessionEventType::ProcessStarted);
            mgr.record_event(3001, event).unwrap();
        }
        let session = mgr.get_session(3001).unwrap();
        assert_eq!(session.events.len(), 3);
    }

    #[test]
    fn test_anomaly_tracks_peak_risk() {
        let mgr = SessionManager::new(100, 1000);
        mgr.start_session(4001, "risk_test").unwrap();
        mgr.record_event(
            4001,
            SessionEvent::new(SessionEventType::Anomaly {
                score: 0.5,
                description: "test".into(),
            }),
        )
        .unwrap();
        mgr.record_event(
            4001,
            SessionEvent::new(SessionEventType::Anomaly {
                score: 0.9,
                description: "high".into(),
            }),
        )
        .unwrap();
        let session = mgr.get_session(4001).unwrap();
        assert!((session.peak_risk_score - 0.9).abs() < 1e-6);
    }

    #[test]
    fn test_active_sessions() {
        let mgr = SessionManager::new(100, 1000);
        mgr.start_session(5001, "a").unwrap();
        mgr.start_session(5002, "b").unwrap();
        mgr.close_session(5001).unwrap();
        let active = mgr.active_sessions();
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].pid, 5002);
    }

    #[test]
    fn test_prune_closed() {
        let mgr = SessionManager::new(100, 1000);
        mgr.start_session(6001, "a").unwrap();
        mgr.start_session(6002, "b").unwrap();
        mgr.close_session(6001).unwrap();
        mgr.prune_closed();
        assert_eq!(mgr.session_count(), 1);
        assert!(mgr.get_session(6002).is_some());
    }
}
