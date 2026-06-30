# OpenSearch 인프라 작업 지침

## 범위

- `infra/opensearch/docker-compose.yml`: 로컬 개발용 단일 노드 OpenSearch와 Dashboards, 포트, 볼륨을 정의한다.
- `infra/opensearch/opensearch_dashboards.yml`: Dashboards의 리스닝 주소와 내부 OpenSearch 연결을 정의한다.
- 이 경로는 이벤트 저장 인프라만 다룬다. `service/common` 저장 코드나 검지·차단 정책은 별도 요청 없이 수정하지 않는다.

## 보안과 변경 경계

- 현재 Compose는 `DISABLE_SECURITY_PLUGIN=true`, `DISABLE_INSTALL_DEMO_CONFIG=true`, `DISABLE_SECURITY_DASHBOARDS_PLUGIN=true`인 인증 없는 개발 기본값이다. 운영이나 공유 환경에 그대로 쓰지 않는다.
- `9200`, `9600`, `5601` 포트 바인딩과 Dashboards의 `server.host: "0.0.0.0"`은 외부 노출 가능성을 만든다. 변경 시 로컬 전용인지, 방화벽·인증·TLS가 있는지, `127.0.0.1` 바인딩으로 충분한지 먼저 확인한다.
- 실제 비밀, 계정·비밀번호, 토큰, 인증서, `.env`, 개인·사내 IP를 커밋하지 않는다. 문서와 설정에는 예제 값과 플레이스홀더만 사용한다.
- 이미지 버전, 메모리, 포트, 인증 설정을 바꾸면 `README.md`의 OpenSearch 안내와 `service/configs/.env.example` 예시 계약에 미치는 영향을 확인한다.

## 실행과 검증

- 정적 검토를 우선한다. YAML, 변수 치환, 포트 바인딩, 볼륨, 보안 플러그인 설정과 diff를 먼저 읽고, 가능하면 컨테이너를 뜨우지 않는 `docker compose -f infra/opensearch/docker-compose.yml config` 만 사용한다.
- `docker compose up`, `down`, `restart`, `pull`과 실행 중인 컨테이너 변경은 명시적 승인 없이 실행하지 않는다.
- `docker compose down -v`, `docker volume rm`, 볼륨 재생성 등 데이터 삭제 작업은 명시적 승인 없이 실행하지 않는다.
- 호스트 바인딩, 방화벽, 역방향 프록시, 인증 해제 등 외부 접근을 늘리는 변경은 명시적 승인 없이 적용하지 않는다.
- 런타임 검증이 정말 필요하면 실행 전에 사용 포트, 예상 메모리·디스크, 기존 볼륨 영향, 네트워크 노출, 중지·롤백 절차를 먼저 적고 승인을 받는다.
