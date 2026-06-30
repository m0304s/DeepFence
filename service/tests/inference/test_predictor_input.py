from __future__ import annotations

import sys
import unittest
from importlib.util import find_spec
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(PROJECT_ROOT / "service" / "common" / "src"))
sys.path.insert(0, str(PROJECT_ROOT / "service" / "inference" / "src"))

ML_DEPENDENCIES_AVAILABLE = find_spec("numpy") is not None and find_spec("catboost") is not None

if ML_DEPENDENCIES_AVAILABLE:
    from deepfence_common import FlowKey, FlowRecord
    from deepfence_common.netflow_features import NETFLOW_V1_FEATURES
    from deepfence_inference.predictor import Predictor
else:
    FlowKey = FlowRecord = Predictor = None
    NETFLOW_V1_FEATURES = []


class _IdentityScaler:
    def transform(self, values):
        return values


@unittest.skipUnless(ML_DEPENDENCIES_AVAILABLE, "선택 ML 의존성이 설치되지 않음")
class PredictorInputTest(unittest.TestCase):
    def setUp(self) -> None:
        self._predictor = Predictor.__new__(Predictor)
        self._predictor._feature_names = list(NETFLOW_V1_FEATURES)
        self._predictor._scaler = _IdentityScaler()
        self._key = FlowKey("192.0.2.10", "198.51.100.20", 51515, 443, "TCP")

    def test_missing_feature_is_rejected(self) -> None:
        features = {name: 1.0 for name in NETFLOW_V1_FEATURES if name != "OUT_PKTS"}
        flow = FlowRecord(key=self._key, features=features)

        with self.assertRaisesRegex(ValueError, "OUT_PKTS"):
            self._predictor._model_input_for(flow)

    def test_all_zero_netflow_vector_is_rejected(self) -> None:
        flow = FlowRecord(
            key=self._key,
            features={name: 0.0 for name in NETFLOW_V1_FEATURES},
        )

        with self.assertRaisesRegex(ValueError, "유효하지 않은 NetFlow"):
            self._predictor._model_input_for(flow)


if __name__ == "__main__":
    unittest.main()
