use grypht_orchestrator::{ComponentStatus, HeartbeatMonitor};

#[test]
fn test_new_empty() {
    let monitor = HeartbeatMonitor::new();
    assert!(monitor.get_unhealthy_components().is_empty());
}

#[test]
fn test_register_component() {
    let monitor = HeartbeatMonitor::new();
    monitor.register_component(1, "test-component".into(), 60);
    let health = monitor.get_component_health(1);
    assert!(health.is_some());
    let h = health.unwrap();
    assert_eq!(h.endpoint_id, 1);
    assert_eq!(h.component_name, "test-component");
    assert_eq!(h.heartbeat_interval_seconds, 60);
    assert_eq!(h.missed_heartbeats, 0);
    assert_eq!(h.status, ComponentStatus::Healthy);
}

#[test]
fn test_register_multiple_components() {
    let monitor = HeartbeatMonitor::new();
    monitor.register_component(1, "comp-a".into(), 30);
    monitor.register_component(2, "comp-b".into(), 60);
    let health1 = monitor.get_component_health(1);
    let health2 = monitor.get_component_health(2);
    assert!(health1.is_some());
    assert!(health2.is_some());
}

#[test]
fn test_register_overwrites_existing() {
    let monitor = HeartbeatMonitor::new();
    monitor.register_component(1, "original".into(), 60);
    monitor.register_component(1, "updated".into(), 30);
    let health = monitor.get_component_health(1).unwrap();
    assert_eq!(health.component_name, "updated");
    assert_eq!(health.heartbeat_interval_seconds, 30);
}

#[test]
fn test_record_heartbeat_resets_missed() {
    let monitor = HeartbeatMonitor::new();
    monitor.register_component(1, "test".into(), 60);
    monitor.record_heartbeat(1);
    let health = monitor.get_component_health(1).unwrap();
    assert_eq!(health.missed_heartbeats, 0);
    assert_eq!(health.status, ComponentStatus::Healthy);
}

#[test]
fn test_record_heartbeat_nonexistent_is_noop() {
    let monitor = HeartbeatMonitor::new();
    monitor.record_heartbeat(99);
    assert!(monitor.get_component_health(99).is_none());
}

#[test]
fn test_check_all_initial_is_healthy() {
    let monitor = HeartbeatMonitor::new();
    monitor.register_component(1, "test".into(), 60);
    let results = monitor.check_all();
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].0, 1);
    assert_eq!(results[0].1, ComponentStatus::Healthy);
}

#[test]
fn test_check_all_multiple_components() {
    let monitor = HeartbeatMonitor::new();
    monitor.register_component(1, "a".into(), 60);
    monitor.register_component(2, "b".into(), 60);
    let results = monitor.check_all();
    assert_eq!(results.len(), 2);
}

#[test]
fn test_get_component_health_nonexistent() {
    let monitor = HeartbeatMonitor::new();
    assert!(monitor.get_component_health(99).is_none());
}

#[test]
fn test_get_unhealthy_components_empty_initially() {
    let monitor = HeartbeatMonitor::new();
    monitor.register_component(1, "healthy".into(), 60);
    let unhealthy = monitor.get_unhealthy_components();
    assert!(unhealthy.is_empty());
}

#[test]
fn test_default_is_empty() {
    let monitor = HeartbeatMonitor::default();
    assert!(monitor.get_unhealthy_components().is_empty());
}
