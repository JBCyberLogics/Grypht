use grypht_orchestrator::{ContainmentAction, ContainmentDispatcher, Verdict};
use uuid::Uuid;

fn make_dispatcher() -> ContainmentDispatcher {
    ContainmentDispatcher::new_with_socket("/nonexistent/grypht-test-socket")
}

#[tokio::test]
async fn test_dispatch_benign_succeeds() {
    let dispatcher = make_dispatcher();
    let result = dispatcher
        .execute_containment(Uuid::new_v4(), Verdict::Benign)
        .await;
    assert!(result.is_ok());
    let r = result.unwrap();
    assert!(r.success);
    assert!(r.actions_taken.is_empty());
    assert!(r.errors.is_empty());
    assert!(r.duration_us >= 0);
}

#[tokio::test]
async fn test_dispatch_critical_fails_with_connection_error() {
    let dispatcher = make_dispatcher();
    let result = dispatcher
        .execute_containment(Uuid::new_v4(), Verdict::Critical {
            reason: "test critical".into(),
        })
        .await;
    assert!(result.is_err());
}

#[tokio::test]
async fn test_dispatch_high_fails_with_connection_error() {
    let dispatcher = make_dispatcher();
    let result = dispatcher
        .execute_containment(Uuid::new_v4(), Verdict::High {
            reason: "test high".into(),
        })
        .await;
    assert!(result.is_err());
}

#[tokio::test]
async fn test_dispatch_medium_fails_with_connection_error() {
    let dispatcher = make_dispatcher();
    let result = dispatcher
        .execute_containment(Uuid::new_v4(), Verdict::Medium {
            reason: "test medium".into(),
        })
        .await;
    assert!(result.is_err());
}

#[tokio::test]
async fn test_dispatch_benign_empty_actions() {
    let dispatcher = make_dispatcher();
    let result = dispatcher
        .execute_containment(Uuid::new_v4(), Verdict::Benign)
        .await
        .unwrap();
    assert!(result.actions_taken.is_empty());
}

#[tokio::test]
async fn test_dispatch_result_has_uvm_id() {
    let uvm_id = Uuid::new_v4();
    let dispatcher = make_dispatcher();
    let result = dispatcher
        .execute_containment(uvm_id, Verdict::Benign)
        .await
        .unwrap();
    assert_eq!(result.uvm_id, uvm_id);
}

#[tokio::test]
async fn test_dispatch_result_has_nonnegative_duration() {
    let dispatcher = make_dispatcher();
    let result = dispatcher
        .execute_containment(Uuid::new_v4(), Verdict::Benign)
        .await
        .unwrap();
    assert!(result.duration_us >= 0);
}

#[test]
fn test_containment_action_debug_and_partial_eq() {
    assert_eq!(ContainmentAction::UvmDestroyed, ContainmentAction::UvmDestroyed);
    assert_ne!(ContainmentAction::UvmDestroyed, ContainmentAction::ProcessTreeFrozen);
}
