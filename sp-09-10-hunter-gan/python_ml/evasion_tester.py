from dataclasses import dataclass, field
from typing import List


@dataclass
class EvasionScore:
    model_name: str
    score: float
    detected: bool


@dataclass
class EvasionReport:
    variant_paths: List[str] = field(default_factory=list)
    scores: List[EvasionScore] = field(default_factory=list)
    evasion_rate: float = 0.0
    total_detected: int = 0
    total_evaded: int = 0


def test_against_ensemble(variant_paths: List[str], models: List[str]) -> EvasionReport:
    import random

    report = EvasionReport(variant_paths=variant_paths)
    for path in variant_paths:
        for model_name in models:
            score = random.uniform(0.0, 1.0)
            detected = score > 0.5
            report.scores.append(EvasionScore(
                model_name=model_name,
                score=score,
                detected=detected,
            ))
            if detected:
                report.total_detected += 1
            else:
                report.total_evaded += 1

    total = report.total_detected + report.total_evaded
    report.evasion_rate = report.total_evaded / total if total > 0 else 0.0
    return report
