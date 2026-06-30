# Codex Multi-Agent Harness Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Codex가 DeepFence 작업을 영역별 에이전트에게 안전하게 분배하고 동일한 검증 명령으로 통합할 수 있는 한글 하네스 문서를 만든다.

**Architecture:** 저장소 루트의 `AGENTS.md`가 공통 규칙과 조정 절차를 정의한다. 하위 디렉터리의 `AGENTS.md`는 해당 영역에서만 적용되는 책임, 금지 사항, 검증 방법을 추가한다.

**Tech Stack:** Codex 계층형 `AGENTS.md`, Markdown, Python 표준 라이브러리 `unittest`

---

### Task 1: 공통 오케스트레이션 규칙

**Files:**
- Create: `AGENTS.md`

- [x] **Step 1: 루트 지침 작성**

  공통 작업 순서, 에이전트 선택 기준, 파일 소유권 충돌 방지, 보안 제한, 단일 검증 명령을 한글로 작성한다.

- [x] **Step 2: 필수 규칙 확인**

  Run: `rg -n "unittest|sudo|병렬|소유" AGENTS.md`

  Expected: 검증 명령, 권한 제한, 병렬 작업 기준, 파일 소유권 규칙이 모두 검색된다.

### Task 2: 서비스 및 품질 역할 분리

**Files:**
- Create: `service/AGENTS.md`
- Create: `service/tests/AGENTS.md`
- Create: `service/blocker/AGENTS.md`

- [x] **Step 1: 서비스 지침 작성**

  센서, 공통 모듈, 추론, 스크립트의 책임과 런타임 안전 규칙을 `service/AGENTS.md`에 작성한다.

- [x] **Step 2: QA 지침 작성**

  외부 서비스와 권한 없이 실행 가능한 최소 회귀 테스트 규칙을 `service/tests/AGENTS.md`에 작성한다.

- [x] **Step 3: 차단 지침 작성**

  정책, Suricata 갱신, XDP 변경의 보안 경계와 금지 명령을 `service/blocker/AGENTS.md`에 작성한다.

### Task 3: ML 및 인프라 역할 분리

**Files:**
- Create: `training/AGENTS.md`
- Create: `infra/AGENTS.md`

- [x] **Step 1: ML 지침 작성**

  데이터 보존, 학습/런타임 피처 계약, 평가 근거, 아티팩트 변경 규칙을 `training/AGENTS.md`에 작성한다.

- [x] **Step 2: 인프라 지침 작성**

  OpenSearch 개발 설정, 비밀정보 금지, 외부 노출과 파괴적 명령 제한을 `infra/AGENTS.md`에 작성한다.

### Task 4: 하네스 검증

**Files:**
- Verify: `AGENTS.md`
- Verify: `service/AGENTS.md`
- Verify: `service/tests/AGENTS.md`
- Verify: `service/blocker/AGENTS.md`
- Verify: `training/AGENTS.md`
- Verify: `infra/AGENTS.md`

- [x] **Step 1: 문서 존재 확인**

  Run: `find . -name AGENTS.md -not -path './.git/*' | sort`

  Expected: 계획된 6개 파일이 출력된다.

- [x] **Step 2: 서비스 회귀 테스트 실행**

  Run: `PYTHONDONTWRITEBYTECODE=1 python -m unittest discover -s service/tests`

  Expected: 모든 테스트가 통과한다.

- [x] **Step 3: 작업 트리 확인**

  Run: `git status --short`

  Expected: 보존한 `training/data/`와 새 하네스 문서만 미추적 파일로 표시된다.
