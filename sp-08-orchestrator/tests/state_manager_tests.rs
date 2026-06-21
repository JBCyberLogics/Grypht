use std::sync::Arc;

use chrono::Utc;
use grypht_orchestrator::{
    PendingAnalysis, ProcessTree, StateManager, ThreatRegister, UvmScores, UvmState,
};
use uuid::Uuid;

fn make_state_manager() -> StateManager {
    let threat_register = Arc::new(ThreatRegister::new());
    let process_tree = Arc::new(ProcessTree::new());
    StateManager::new(threat_register, process_tree)
}

fn make_uvm_state(id: Uuid) -> UvmState {
    UvmState {
        uvm_id: id,
        pid: 1234,
        process_name: "test.exe".into(),
        status: "running".into(),
        elapsed_ms: 100,
        lifespan_ms: 5000,
        scores: UvmScores {
            static_ai: None,
            esca: None,
            behavioral: None,
        },
        verdict: None,
    }
}

#[test]
fn test_new_has_no_active_uvms() {
    let sm = make_state_manager();
    assert!(sm.get_active_uvms().is_empty());
}

#[test]
fn test_new_has_no_pending_analyses() {
    let sm = make_state_manager();
    assert!(sm.get_pending_analyses().is_empty());
}

#[test]
fn test_new_has_no_event_history() {
    let sm = make_state_manager();
    assert!(sm.get_event_history().is_empty());
}

#[test]
fn test_new_protection_status_active() {
    let sm = make_state_manager();
    let status = sm.get_protection_status();
    assert_eq!(status.status, "active");
    assert_eq!(status.engines_total, 13);
}

#[test]
fn test_add_and_get_uvm() {
    let sm = make_state_manager();
    let id = Uuid::new_v4();
    sm.add_uvm(id, make_uvm_state(id));
    let uvms = sm.get_active_uvms();
    assert_eq!(uvms.len(), 1);
    assert_eq!(uvms[0].0, id);
    assert_eq!(uvms[0].1.process_name, "test.exe");
}

#[test]
fn test_remove_uvm_returns_state() {
    let sm = make_state_manager();
    let id = Uuid::new_v4();
    sm.add_uvm(id, make_uvm_state(id));
    let removed = sm.remove_uvm(&id);
    assert!(removed.is_some());
    assert_eq!(removed.unwrap().uvm_id, id);
    assert!(sm.get_active_uvms().is_empty());
}

#[test]
fn test_remove_nonexistent_uvm() {
    let sm = make_state_manager();
    let removed = sm.remove_uvm(&Uuid::new_v4());
    assert!(removed.is_none());
}

#[test]
fn test_update_uvm_score_static_ai() {
    let sm = make_state_manager();
    let id = Uuid::new_v4();
    sm.add_uvm(id, make_uvm_state(id));
    sm.update_uvm_score(&id, "static_ai", 0.85);
    let uvms = sm.get_active_uvms();
    let scores = &uvms[0].1.scores;
    assert!((scores.static_ai.unwrap() - 0.85).abs() < 1e-6);
    assert!(scores.esca.is_none());
    assert!(scores.behavioral.is_none());
}

#[test]
fn test_update_uvm_score_esca() {
    let sm = make_state_manager();
    let id = Uuid::new_v4();
    sm.add_uvm(id, make_uvm_state(id));
    sm.update_uvm_score(&id, "esca", 0.75);
    let uvms = sm.get_active_uvms();
    let scores = &uvms[0].1.scores;
    assert!((scores.esca.unwrap() - 0.75).abs() < 1e-6);
}

#[test]
fn test_update_uvm_score_behavioral() {
    let sm = make_state_manager();
    let id = Uuid::new_v4();
    sm.add_uvm(id, make_uvm_state(id));
    sm.update_uvm_score(&id, "behavioral", 0.65);
    let uvms = sm.get_active_uvms();
    let scores = &uvms[0].1.scores;
    assert!((scores.behavioral.unwrap() - 0.65).abs() < 1e-6);
}

#[test]
fn test_update_uvm_score_clamps_value() {
    let sm = make_state_manager();
    let id = Uuid::new_v4();
    sm.add_uvm(id, make_uvm_state(id));
    sm.update_uvm_score(&id, "static_ai", 1.5);
    let uvms = sm.get_active_uvms();
    let scores = &uvms[0].1.scores;
    assert!((scores.static_ai.unwrap() - 1.0).abs() < 1e-6);
}

#[test]
fn test_update_uvm_score_unknown_type_ignored() {
    let sm = make_state_manager();
    let id = Uuid::new_v4();
    sm.add_uvm(id, make_uvm_state(id));
    sm.update_uvm_score(&id, "invalid", 0.5);
    let uvms = sm.get_active_uvms();
    let scores = &uvms[0].1.scores;
    assert!(scores.static_ai.is_none());
    assert!(scores.esca.is_none());
    assert!(scores.behavioral.is_none());
}

#[test]
fn test_all_scores_present_true() {
    let sm = make_state_manager();
    let id = Uuid::new_v4();
    sm.add_uvm(id, make_uvm_state(id));
    sm.update_uvm_score(&id, "static_ai", 0.9);
    sm.update_uvm_score(&id, "esca", 0.8);
    sm.update_uvm_score(&id, "behavioral", 0.7);
    assert!(sm.all_scores_present(&id));
}

#[test]
fn test_all_scores_present_false() {
    let sm = make_state_manager();
    let id = Uuid::new_v4();
    sm.add_uvm(id, make_uvm_state(id));
    sm.update_uvm_score(&id, "static_ai", 0.9);
    assert!(!sm.all_scores_present(&id));
}

#[test]
fn test_all_scores_present_nonexistent_uvm() {
    let sm = make_state_manager();
    assert!(!sm.all_scores_present(&Uuid::new_v4()));
}

#[test]
fn test_add_and_remove_analysis() {
    let sm = make_state_manager();
    let id = Uuid::new_v4();
    let analysis = PendingAnalysis {
        request_id: id,
        file_path: "/tmp/file".into(),
        file_hash: "hash".into(),
        submitted_at: Utc::now(),
        status: "pending".into(),
    };
    sm.add_analysis(analysis);
    assert_eq!(sm.get_pending_analyses().len(), 1);
    let removed = sm.remove_analysis(&id);
    assert!(removed.is_some());
    assert!(sm.get_pending_analyses().is_empty());
}

#[test]
fn test_record_event() {
    let sm = make_state_manager();
    let id = Uuid::new_v4();
    sm.record_event(id, "test event".into());
    let events = sm.get_event_history();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].0, id);
    assert_eq!(events[0].1, "test event");
}

#[test]
fn test_get_threat_register() {
    let sm = make_state_manager();
    let reg = sm.get_threat_register();
    assert_eq!(reg.count(), 0);
}

#[test]
fn test_get_process_tree() {
    let sm = make_state_manager();
    let tree = sm.get_process_tree();
    assert_eq!(tree.count(), 0);
}

#[test]
fn test_add_threat_increments_today() {
    let sm = make_state_manager();
        let rec = grypht_orchestrator::ThreatRecord {
            threat_id: Uuid::new_v4(),
            uvm_id: Uuid::new_v4(),
            classification: "test".into(),
            severity: "high".into(),
            file_hash: "hash".into(),
            file_path: "/tmp/test".into(),
            detection_timestamp: Utc::now(),
            detection_methods: vec!["static".into()],
            fused_score: 0.9,
            static_ai_score: 0.8,
            esca_score: 0.75,
            behavioral_score: 0.7,
            files_affected: 1,
            containment_success: false,
            forensic_path: None,
            mitre_techniques: Vec::new(),
        };
    let before = sm.get_protection_status().threats_today;
    sm.add_threat(rec);
    let after = sm.get_protection_status().threats_today;
    assert_eq!(after, before + 1);
}
