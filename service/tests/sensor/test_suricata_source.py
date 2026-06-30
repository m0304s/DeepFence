from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(PROJECT_ROOT / "service" / "common" / "src"))
sys.path.insert(0, str(PROJECT_ROOT / "service" / "sensor" / "src"))

from deepfence_common import RuntimePaths
from deepfence_common.netflow_features import NETFLOW_V1_FEATURES
from deepfence_sensor.suricata_source import SuricataTailer


class SuricataSourceTest(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary_directory = tempfile.TemporaryDirectory()
        project_root = Path(self._temporary_directory.name)
        processed_dir = project_root / "processed"
        processed_dir.mkdir()
        (processed_dir / "feature_names.json").write_text(
            json.dumps(NETFLOW_V1_FEATURES),
            encoding="utf-8",
        )
        paths = RuntimePaths(
            project_root=project_root,
            processed_dir=processed_dir,
            model_dir=project_root / "models",
        )
        self._tailer = SuricataTailer(
            project_root / "logs",
            paths,
            feature_set="netflow_v1",
        )

    def tearDown(self) -> None:
        self._temporary_directory.cleanup()

    @staticmethod
    def _alert_event() -> dict:
        return {
            "event_type": "alert",
            "flow_id": 42,
            "src_ip": "192.0.2.10",
            "dest_ip": "198.51.100.20",
            "src_port": 51515,
            "dest_port": 443,
            "proto": "TCP",
            "alert": {
                "signature": "ET TEST Suspicious TLS",
                "signature_id": 2100001,
                "severity": 2,
            },
        }

    @staticmethod
    def _flow_event() -> dict:
        return {
            "event_type": "flow",
            "flow_id": 42,
            "src_ip": "192.0.2.10",
            "dest_ip": "198.51.100.20",
            "src_port": 51515,
            "dest_port": 443,
            "proto": "TCP",
            "app_proto": "tls",
            "tcp": {"tcp_flags": "18"},
            "flow": {
                "state": "closed",
                "reason": "shutdown",
                "pkts_toserver": 4,
                "pkts_toclient": 3,
                "bytes_toserver": 600,
                "bytes_toclient": 400,
                "age": 1.5,
            },
        }

    def test_alert_is_cached_instead_of_returned_as_ml_flow(self) -> None:
        self.assertIsNone(self._tailer._parse_event(self._alert_event()))

    def test_cached_alert_is_merged_into_subsequent_flow(self) -> None:
        self._tailer._parse_event(self._alert_event())

        flow = self._tailer._parse_event(self._flow_event())

        self.assertIsNotNone(flow)
        assert flow is not None
        self.assertEqual(set(flow.features), set(NETFLOW_V1_FEATURES))
        self.assertEqual(flow.features["TOTAL_PKTS"], 7.0)
        self.assertEqual(flow.features["TOTAL_BYTES"], 1000.0)
        self.assertEqual(flow.metadata["suricata_alert_signature"], "ET TEST Suspicious TLS")
        self.assertEqual(flow.metadata["suricata_alert_severity"], 2)


if __name__ == "__main__":
    unittest.main()
