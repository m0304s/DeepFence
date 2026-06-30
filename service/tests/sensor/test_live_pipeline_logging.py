from __future__ import annotations

import sys
import unittest
from pathlib import Path
from types import SimpleNamespace


PROJECT_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(PROJECT_ROOT / "service" / "scripts"))

from run_live_detect import _log_detection_result


class _CapturingLogger:
    def info(self, *args) -> None:
        self.message = args[0] % args[1:]


class LivePipelineLoggingTest(unittest.TestCase):
    def test_detection_log_includes_feature_health(self) -> None:
        logger = _CapturingLogger()
        flow = SimpleNamespace(
            key=SimpleNamespace(
                src_ip="192.0.2.10",
                src_port=51515,
                dst_ip="198.51.100.20",
                dst_port=443,
                protocol="TCP",
            ),
            features={"PROTOCOL": 6.0, "TOTAL_BYTES": 1000.0, "OUT_BYTES": 0.0},
            metadata={"source": "suricata-eve", "packet_count": 7},
        )
        result = SimpleNamespace(
            flow=flow,
            label="Benign",
            confidence=0.95,
            risk_score=100,
            action="alert",
            should_block=False,
            policy_reason="allowlisted-label",
            observation_count=0,
            matched_rules=(),
            matched_signatures=(),
            matched_behaviors=(),
            suspicious=False,
            suspicious_reason="",
            probabilities={"Benign": 0.95, "Infiltration": 0.05},
        )

        _log_detection_result(logger, "실시간 파이프라인 완료", result)

        self.assertIn("features=3", logger.message)
        self.assertIn("zero_features=1", logger.message)
        self.assertIn("label=Benign", logger.message)
        self.assertIn("action=alert", logger.message)
        self.assertIn("top3=[Benign=0.9500, Infiltration=0.0500]", logger.message)


if __name__ == "__main__":
    unittest.main()
