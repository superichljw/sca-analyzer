# SCA Analyzer 작업 일지 (Worklog)

## 전체 진행 현황

| 단계 | 작업 내용 | 상태 |
| :---: | :--- | :---: |
| 1단계 | 프로젝트 초기 세팅 및 `build.gradle` 구성 (Shadow `relocate` 포함) | 완료 |
| 2단계 | 도메인 모델 및 Public API 골격 (`ScaAnalyzer`, `ScaReport` 등) | 완료 |
| 3단계 | 1~2단계 파이프라인 구현 (CycloneDX 파서, 의존성 그래프, OSV 클라이언트 & 캐시) | 완료 |
| 4단계 | 3단계 파이프라인 구현 (Maven Resolver 시뮬레이터, `japicmp` 호환성 검증) | 완료 |
| 5단계 | JUnit 5 통합 테스트 작성 (샘플 CycloneDX JSON 기반 전체 파이프라인 검증) | 완료 |
| 6단계 | 리포트 생성기(JSON/HTML/Markdown) 및 빌드 연동 구성 | 완료 |
| 7단계 | 단일 JAR 배포 (`sca-analyzer-cli`), `jcl-over-slf4j` 버그 수정 및 루트 `/dist` 수집 | 완료 |
| 8단계 | 리포트 해석 가이드(`REPORT_GUIDE.md`) 작성 및 `UPGRADE_PARENT` 메이저 점프 차단·후보 OSV 재검증 보강 | 완료 |
| 9단계 | `Used in Source` 컬럼 추가(취약 JAR 전체 클래스 사용처 추적 + 임의 제외 없음), `sca-maven-plugin` 제거, HTML 표/배경 레이아웃 수정 | 완료 |
| 10단계 | `GradleProjectExtractor` 추가, Maven·Gradle·SBOM 단일 CLI JAR 통합 및 단일 Gradle 루트 프로젝트(`src/`)로 평탄화 | 완료 |
| 11단계 | 분석 결과 출력 폴더에 SBOM 원본(`sbom.json`, CycloneDX 1.5 JSON) 자동 함께 저장 | 완료 |
| 12단계 | 번들·리패키징 아티팩트 PURL 확장 매핑(`BundledArtifactAliases`) 구현으로 OSV 미검출 보완 | 완료 |
| 13단계 | HTML 리포트 인터랙티브 UI 개선 (심각도 카드 필터링, 섹션 접기/토글 버튼, `Used in Source` 접이식 목록) | 완료 |

---

## 2026-12-10

### 1단계 ~ 7단계: 핵심 엔진, 리포트 생성기, 무설치 단일 JAR 배포
- 핵심 엔진: CycloneDX 파서 + 양방향 `DependencyGraph`, `OsvClient` 배치 조회 + 병렬 상세 보강 + `FileVulnerabilityCache`(TTL 12h), `MavenArtifactResolver` + `UpgradeAdvisor`(`UPGRADE_PARENT` 우선 / `OVERRIDE_SAFE`·`OVERRIDE_BREAKING_WARNING` via `JapicmpCompatibilityChecker`), `ReportWriters`(JSON/Markdown/HTML), 오프라인 및 라이브(`-Dsca.live.tests=true`) 통합 테스트 통과
- **Shaded JAR `LogFactory` 누락 버그 수정:** `exclude(dependency('org.slf4j:slf4j-api:.*'))`만 제외해 `jcl-over-slf4j`가 relocate 포함되도록 수정
- **Maven `pom.xml` 직접 해석기 (`MavenPomExtractor`):** `<parent>`, `<properties>`, `<dependencyManagement>`(BOM 포함) 및 전체 전이 의존성 트리 직접 해석 (`<scope>system</scope>`·`<scope>test</scope>` 안전 제외)

### 8단계: 리포트 해석 가이드 및 업그레이드 추천 안전성 강화
- [REPORT_GUIDE.md](REPORT_GUIDE.md) 작성
- `UpgradeAdvisor`: `UPGRADE_PARENT` 시 부모(`A`)와 전이 대상(`B`) 모두 같은 메이저 버전 라인 내 탐색 + `VulnerabilityScanner.checkCandidates`로 추천 후보 OSV 0건 재검증

### 9단계: `Used in Source` 별도 컬럼 추가 (A안), `sca-maven-plugin` 제거, HTML 레이아웃 수정
- 취약점 및 `japicmp` Breaking Change 임의 제외 완전 제거
- `SourceUsageScanner.findLibraryUsages(Path jarPath)` 추가: 취약 JAR 클래스/패키지 기준 프로젝트 소스 사용 위치(`file:line`) 탐색 + Breaking API 직접 호출 시 `BREAKING` 태그 표기
- HTML/Markdown 리포트 두 표 모두 `Used in Source` 별도 컬럼 추가 + HTML `table-layout: fixed`, `.table-wrap`, `<colgroup>`, `overflow-wrap: anywhere` 적용으로 글자 칸 벗어남/배경 분리 완전 해결
- 불필요한 `sca-maven-plugin` 모듈 제거

### 10단계: Maven·Gradle·SBOM 단일 CLI JAR 통합 및 단일 루트 Gradle 프로젝트 평탄화
- **`GradleProjectExtractor` (`io.sca.core.sbom`) 구현:**
  - 대상 Gradle 프로젝트(`build.gradle` / `build.gradle.kts`, 단일/멀티모듈)의 `./gradlew`(없으면 `gradle`)를 임시 `--init-script`와 함께 실행해 `runtimeClasspath`(폴백 `compileClasspath`) 의존성 트리와 루트 부모 관계를 JSON으로 추출
  - `-Dorg.gradle.configuration-cache=false` 적용으로 Gradle 6~9 전 버전 호환
- **`ScaAnalyzer.analyzeGradle(...)` 및 `ScaCli` 통합:**
  - `--gradle <dir|file>`, `--gradle-config <name>` 옵션 추가 및 `bom.json` / `pom.xml` / `build.gradle(.kts)` 자동 감지 지원
- **단일 프로젝트 구조 평탄화 (`sca-gradle-plugin` 및 2중 `sca-core/` 제거):**
  - `sca-core/src` → 루트 `src/`로 이동하고 단일 `build.gradle` + `settings.gradle`로 통합
  - 최종 `dist/` 산출물 2종 생성 (`./gradlew clean build`):
    - `dist/sca-analyzer-cli.jar` (Maven + Gradle + SBOM 통합 실행형 단일 JAR)
    - `dist/sca-core.jar` (Java 코드 직접 import용 코어 라이브러리 JAR)
- **오프라인 실제 Gradle 프로젝트 통합 테스트 (`GradleProjectExtractorTest`) 추가** 및 [README.md](README.md)에 클래스 호출 흐름·Java 17 미만 실행 가이드 문서화

### 11단계: 리포트 출력 시 SBOM 원본(`sbom.json`) 함께 생성
- `CycloneDxSbomParser` / `SbomParseResult`: `--sbom` 입력 시 원본 SBOM JSON 원문(`rawSbomJson`) 보존
- `CycloneDxSbomSerializer` 구현: `--sbom` 입력 시 원본 JSON 그대로 반환, `--pom`/`--gradle` 분석 시 추출된 전체 컴포넌트와 `DependencyGraph`를 표준 **CycloneDX 1.5 JSON**으로 직렬화
- `ScaReport`: `@JsonIgnore String sbomJson` 필드 추가(`sca-report.json` 중복 직렬화 방지, 기존 8-인자 생성자 호환 유지)
- `ReportFormat.SBOM("sbom.json")` 및 `SbomReportGenerator` 추가, `ScaCli` 기본 출력 포맷을 `json,markdown,html,sbom` 4종으로 확장
- `CycloneDxSbomSerializerTest` 및 `ReportWritersTest`로 원본 보존 + CycloneDX 1.5 라운드트립 파싱 검증 완료

---

## 2026-12-11

### 12단계: 번들·리패키징 아티팩트 PURL 확장 매핑 (`BundledArtifactAliases`)
- **배경:** GHSA/OSV에서 취약점이 원본 모듈(`org.apache.tomcat:tomcat-util`, `io.netty:netty-codec-http` 등)에만 등록되고, 동일 바이트코드를 합쳐 배포하는 번들 JAR(`org.apache.tomcat.embed:tomcat-embed-core`, `io.netty:netty-all` 등)에는 누락되는 미검출(False Negative) 사례 확인 (예: `CVE-2026-53434`)
- **`BundledArtifactAliases` (`io.sca.core.vuln`) 구현:**
  - Apache Tomcat Embedded(`tomcat-embed-core`, `tomcat-embed-websocket`, `tomcat-embed-el`, `tomcat-embed-jasper`), Netty(`netty-all`), Eclipse Jetty Aggregate(`jetty-all`, `jetty-all-server`), ActiveMQ(`activemq-all`), Jersey RI(`jaxrs-ri`)의 동일 버전 원본 모듈 매핑 추가
- **`VulnerabilityScanner.checkCandidates` 개선:**
  - Stage 2 초기 스캔과 Stage 3 업그레이드 후보 OSV 재검증 모두에서 번들 아티팩트 별칭 PURL을 배치 조회에 자동 포함
  - 각 PURL을 로컬 캐시에 독립 저장(기존 캐시와 즉시 호환)하고, 결과 병합 시 취약점 `id` 및 `aliases`(CVE 등) 기준으로 중복 제거
- **`BundledArtifactAliasesTest` 추가:** `CVE-2026-53434` 병합 검출, 중복 CVE 제거, `tomcat-embed-el` 무오탐, 기존 캐시 부분 히트 + 재실행 전체 히트 검증 완료

### 13단계: HTML 리포트 인터랙티브 UI 개선 (`HtmlReportGenerator`)
- **상단 요약 카드 클릭 필터링:** `Total Components`(전체 보기) 및 `Critical` / `High` / `Medium` / `Low` 카드 클릭 시 `Recommendations`와 `Findings` 두 표 동시 필터링 및 재클릭 시 전체 복귀 토글
- **섹션 접기/펼치기 & 상단 `Recommendations` / `Findings` 토글 버튼:** 두 섹션 모두 최초 로드 시 접힌 상태(`<details class="report-section">`), 상단 섹션 버튼 클릭 시 해당 섹션만 단독 표시 + 자동 펼침(재클릭 시 두 섹션 복구)
- **`Used in Source` 접이식 박스(`<details class="usage-box">`):** 사용 건수·파일 수·`BREAKING` 건수 요약을 기본 접힌 상태로 표시하고, 펼침 시 스크롤 가능한 목록(`max-height: 240px`)으로 출력해 행 높이 과다 문제 해결

---

## 요약: 타 프로젝트 빠른 적용법 (어느 PC·CI에서나 `~/.m2`·플러그인 설치 불필요)

1. 이 프로젝트 루트에서 `./gradlew clean build` → `dist/`에 배포 JAR 2종 생성
2. **Maven & Gradle 공통:** `dist/sca-analyzer-cli.jar` **1개만** 타 프로젝트 `libs/`에 복사
   - **단독 실행:** `java -jar libs/sca-analyzer-cli.jar` (자동 감지)
   - **Maven 빌드 연동:** `pom.xml`에 `exec-maven-plugin:3.1.0` 등록 → `mvn verify` → `target/sca-reports/` (`sca-report.{html,json,md}` + `sbom.json`)
   - **Gradle 빌드 연동:** `build.gradle`에 `tasks.register('scaCheck', Exec)` 등록 → `./gradlew build` → `build/reports/sca/` (`sca-report.{html,json,md}` + `sbom.json`)
3. **Java 코드 직접 호출:** `dist/sca-core.jar` import → `ScaAnalyzer.builder().build().analyzePom(...)` / `.analyzeGradle(...)` / `.analyze(...)`
