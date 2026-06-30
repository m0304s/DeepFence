# 서비스 작업 지침

## 책임과 흐름

- `common/src/deepfence_common`: 런타임 설정·경로, 스키마, NetFlow 피처, 시그니처, 로깅과 이벤트 저장을 공유한다.
- `sensor/src/deepfence_sensor`: mock 또는 Suricata `eve.json`을 `FlowRecord`로 변환한다. 수집 단계에서 추론·차단 정책을 만들지 않는다.
- `inference/src/deepfence_inference`: 피처 순서를 맞추고 스케일러와 CatBoost 모델로 `DetectionResult`를 만든다. 최종 정책 판단은 blocker에 둔다.
- `scripts`: 패키지를 조립하는 진입점이다. `run_detect_only.py`는 샘플 1건, `run_live_detect.py`는 수집 → 추론 → 정책 → 선택적 저장·차단 루프를 실행한다.
- 기존 `RuntimeConfig`, `RuntimePaths`, 스키마, 피처·시그니처 도우미와 현재 조립 패턴을 먼저 재사용한다. 새 추상화보다 책임이 있는 기존 함수의 최소 diff를 택한다.

## 변경과 검증

- 동작을 바꾸면 `service/tests`의 가장 가까운 영역에 실패를 재현하는 최소 `unittest` 회귀 테스트를 추가한다.
- fake/mock와 직접 함수 호출로 검증한다. 외부 서비스, 네트워크, root 권한, 실모델 파일 없이 통과해야 한다.
- 기본 전체 검증은 저장소 루트에서 실행한다.

```sh
PYTHONDONTWRITEBYTECODE=1 python -m unittest discover -s service/tests
```

- 검증 과정에서 Suricata, XDP, iptables, OpenSearch 또는 실 CatBoost 모델을 시작하거나 변경하지 않는다.
