# 서비스 QA 지침

- 이 디렉터리는 `service` 런타임 동작의 회귀 검증만 담당한다. 제품 코드는 해당 패키지에서 고치고, 여기에는 재현과 기대 결과만 둔다.
- 표준 라이브러리 `unittest`를 기본으로 사용한다. pytest 의존성, 플러그인, fixture를 추가하지 않는다.
- 한 결함을 드러내는 가장 작은 테스트를 작성한다. 기존 테스트처럼 필요한 `src` 경로만 추가하고, 공개 함수 또는 가장 가까운 순수 함수를 직접 호출한다.
- 파일·시간·환경 변수·서브프로세스 경계는 `tempfile`, `unittest.mock`, 작은 fake로 대체한다. 실제 Suricata, XDP/eBPF, iptables, OpenSearch, CatBoost 모델이나 네트워크에 의존하지 않는다.
- 전역 환경이나 모듈 상태를 바꿨다면 테스트 종료 전에 복원한다. 순서와 로컬 장비 상태에 무관하게 반복 실행돼야 한다.
- 전체 검증은 `PYTHONDONTWRITEBYTECODE=1 python -m unittest discover -s service/tests`로 실행한다.
- 실패를 보고할 때는 코드 결함과 환경 문제를 구분한다. 재현되는 assertion 실패는 결함으로, 선택 의존성·권한·바이너리 누락은 실행 환경 문제로 명시하고 실제 실행한 명령과 오류를 함께 남긴다.
