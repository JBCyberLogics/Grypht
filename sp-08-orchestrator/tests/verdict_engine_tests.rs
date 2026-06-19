use chrono::Utc;
use grypht_orchestrator::{FusionResult, Thresholds, Verdict, VerdictEngine};
use uuid::Uuid;

fn make_fusion(score: f64) -> FusionResult {
    FusionResult {
        fused_score: score,
        static_ai_score: score,
        esca_score: score,
        behavioral_score: score,
        canary_triggered: false,
        prior_used: 0.001,
        confidence: if score > 0.5 { score } else { 1.0 - score },
        timestamp: Utc::now(),
    }
}

#[test]
fn test_evaluate_critical() {
    let engine = VerdictEngine::new(Thresholds::default());
    let result = engine.evaluate(make_fusion(0.95), Uuid::new_v4());
    assert!(matches!(result, Verdict::Critical { .. }));
}

#[test]
fn test_evaluate_high() {
    let engine = VerdictEngine::new(Thresholds::default());
    let result = engine.evaluate(make_fusion(0.80), Uuid::new_v4());
    assert!(matches!(result, Verdict::High { .. }));
}

#[test]
fn test_evaluate_medium() {
    let engine = VerdictEngine::new(Thresholds::default());
    let result = engine.evaluate(make_fusion(0.60), Uuid::new_v4());
    assert!(matches!(result, Verdict::Medium { .. }));
}

#[test]
fn test_evaluate_benign() {
    let engine = VerdictEngine::new(Thresholds::default());
    let result = engine.evaluate(make_fusion(0.30), Uuid::new_v4());
    assert!(matches!(result, Verdict::Benign));
}

#[test]
fn test_evaluate_exact_boundary() {
    let engine = VerdictEngine::new(Thresholds {
        critical: 0.92,
        high: 0.75,
        medium: 0.50,
    });
    assert!(matches!(engine.evaluate(make_fusion(0.92), Uuid::new_v4()), Verdict::Critical { .. }));
    assert!(matches!(engine.evaluate(make_fusion(0.75), Uuid::new_v4()), Verdict::High { .. }));
    assert!(matches!(engine.evaluate(make_fusion(0.50), Uuid::new_v4()), Verdict::Medium { .. }));
}

#[test]
fn test_update_thresholds_affects_evaluation() {
    let engine = VerdictEngine::new(Thresholds {
        critical: 0.99,
        high: 0.95,
        medium: 0.90,
    });
    // 0.85 < 0.90, so Benign
    let result = engine.evaluate(make_fusion(0.85), Uuid::new_v4());
    assert!(matches!(result, Verdict::Benign));

    engine.update_thresholds(Thresholds {
        critical: 0.90,
        high: 0.80,
        medium: 0.70,
    });
    // 0.85 >= 0.80, so High
    let result = engine.evaluate(make_fusion(0.85), Uuid::new_v4());
    assert!(matches!(result, Verdict::High { .. }));
}

#[test]
fn test_get_thresholds_roundtrip() {
    let thresholds = Thresholds {
        critical: 0.95,
        high: 0.80,
        medium: 0.60,
    };
    let engine = VerdictEngine::new(thresholds.clone());
    let got = engine.get_thresholds();
    assert!((got.critical - 0.95).abs() < 1e-6);
    assert!((got.high - 0.80).abs() < 1e-6);
    assert!((got.medium - 0.60).abs() < 1e-6);
}

#[test]
fn test_evaluate_with_canary_fusion() {
    let engine = VerdictEngine::new(Thresholds::default());
    let fusion = FusionResult {
        fused_score: 1.0,
        static_ai_score: 0.0,
        esca_score: 0.0,
        behavioral_score: 0.0,
        canary_triggered: true,
        prior_used: 0.001,
        confidence: 1.0,
        timestamp: Utc::now(),
    };
    let result = engine.evaluate(fusion, Uuid::new_v4());
    assert!(matches!(result, Verdict::Critical { .. }));
}

#[test]
fn test_verdict_contains_reason() {
    let engine = VerdictEngine::new(Thresholds::default());
    let result = engine.evaluate(make_fusion(0.95), Uuid::new_v4());
    match result {
        Verdict::Critical { reason } => assert!(!reason.is_empty()),
        _ => panic!("Expected Critical"),
    }
}
