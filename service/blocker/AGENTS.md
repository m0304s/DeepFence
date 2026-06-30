# 차단 영역 보안 지침

## 보안 경계

- `policy.py`는 모델 결과, 시그니처, allowlist, 점수와 반복 관측을 조합해 탐지 조치만 결정한다.
- `behavior.py`는 시간 창 안의 포트 스캔·fan-out 관측을 집계한다. 단일 관측을 실제 차단 근거로 확대하지 않는다.
- `suricata_updater.py`는 룰 파일, iptables, Suricata reload와 XDP blocklist를 바꾸는 실행 경계다.
- `xdp_manager.py`와 `xdp_blocker.c`는 인터페이스 attach/detach 및 커널 패킷 drop 경계다. 작은 변경도 차단 범위와 byte order를 검토한다.

## 안전 규칙

- 외부 입력 IP는 `ipaddress.ip_address`로 먼저 검증한다. 유효하지 않은 값과 private, loopback, link-local, multicast, unspecified, reserved 등 안전·특수 범위는 기본적으로 실시간 차단 대상에서 제외한다.
- IP·레이블 allowlist를 우선 적용하고, 신뢰 경감 규칙을 보존한다. 임계값과 반복 관측 횟수는 보수적으로 다루며 우회나 완화는 명시 요구와 회귀 테스트가 있을 때만 한다.
- `sudo`, iptables 삽입·삭제, XDP attach/detach, Suricata 실행·reload, 실제 트래픽 차단은 사용자의 명시적 승인 없이 실행하지 않는다.
- subprocess 명령은 인자 배열로 구성하고 `unittest.mock`으로 정확한 프로그램·인자·호출 조건을 검증한다. 테스트에서 명령을 실제 실행하지 않는다.
- `DetectionResult.should_block`나 `action`은 정책상 탐지·차단 후보 의미다. 커널·방화벽·Suricata에 실제 적용됐다는 의미로 기록하거나 검증하지 않는다.
- 변경 후 가장 작은 `unittest` 회귀 테스트와 서비스 전체 테스트를 실행한다. root, 네트워크, BCC, Suricata 없이 검증 가능한 경계를 유지한다.
