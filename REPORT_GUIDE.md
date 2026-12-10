# SCA 리포트 결과 해석 및 조치 가이드

`sca-analyzer` 실행 후 생성되는 리포트(`sca-report.html`, `sca-report.md`, `sca-report.json`)의 각 항목이 무엇을 의미하며, **실제 프로젝트(`pom.xml` / `build.gradle`)에서 어떤 순서로 어떻게 조치하면 되는지** 정리한 가이드입니다.

---

## 1. 생성되는 리포트 파일 3종

| 파일명 | 추천 용도 |
| :--- | :--- |
| **`sca-report.html`** | **사람이 브라우저로 가장 보기 좋은 리포트** (심각도/전략 색상 배지, `Used in Source` 컬럼, Breaking Changes 접기/펼치기 포함) |
| **`sca-report.md`** | GitHub / GitLab PR 코멘트, 사내 위키(Confluence 등), 이슈 티켓에 그대로 붙여넣기용 |
| **`sca-report.json`** | CI 파이프라인 자동화, 대시보드 연동, 스크립트 파싱용 원본 데이터 |

> 가장 먼저 **`sca-report.html`**을 브라우저로 열어서 확인하는 것을 권장합니다.

---

## 2. 상단 요약 카드(Summary) 해석

| 항목 | 의미 |
| :--- | :--- |
| **Total Components** | 프로젝트에서 추출된 전체 의존성 수 (직접 의존성 + 전이 의존성 합계) |
| **Scanned / Excluded** | 실제 OSV 취약점 조회를 수행한 수 / `excludeGroupIdPrefixes`로 제외된 내부 모듈 수 |
| **Critical / High / Medium / Low** | 발견된 **개별 취약점(CVE/GHSA) 건수** (심각도별 집계) |

> **참고:** 취약점이 하나도 없으면 초록색 안내 박스(`No known vulnerabilities were detected.`)만 표시됩니다.

---

## 3. 섹션 1: `Verified Upgrade Recommendations` (핵심 조치 표)

리포트에서 **가장 먼저 봐야 할 실무 조치 목록**입니다. 취약점 여러 개를 라이브러리 단위로 묶어 **"결국 어떤 라이브러리를 몇 버전으로 올리면 안전한지"**를 정리해 줍니다.

### 3-1. 컬럼별 의미

| 컬럼명 | 의미 |
| :--- | :--- |
| **Strategy** | 추천 조치 전략 배지 (초록 = 바로 적용 권장, 빨강 = 호환성 주의, 노랑 = 추가 확인 필요, 회색 = 패치 없음) |
| **Target Component** | **실제로 버전을 올려야 할 대상 라이브러리** (`groupId:artifactId`) |
| **Upgrade (`Current -> Recommended`)** | 현재 사용 중인 버전 → **취약점을 해결하는 최소 안전 버전** |
| **Binary Compat** | `japicmp` 바이트코드 호환성 검증 결과 (`PASS` / `BREAKING` / `UNVERIFIED`) |
| **Used in Source** | **우리 프로젝트 소스(`src/main/...`)에서 해당 취약 라이브러리(또는 Breaking API)를 직접 `import`/사용하고 있는 파일명과 줄번호** (직접 참조가 없으면 `-`) |
| **Resolves** | 이 업그레이드 1번으로 **한꺼번에 해결되는 CVE/GHSA 목록** |
| **Details / Reason** | 추천 근거 및 `japicmp`에서 감지된 전체 `Breaking Changes` 목록 (임의 제외 없이 전부 표시) |

> **`Used in Source` 컬럼 읽는 법:**
> - 일반 항목(`src/main/java/.../Test.java:12 (JsonFactory)`): 해당 취약 라이브러리의 클래스를 우리 프로젝트 소스에서 직접 사용 중임을 뜻합니다.
> - **`BREAKING` 태그 항목**(`BREAKING src/main/java/.../Test.java:42 (JavaBigDecimalParser#parseBigDecimal())`): `japicmp`에서 깨짐이 감지된 클래스/메서드를 우리 소스가 직접 호출 중이므로 **업그레이드 전 코드 수정이 반드시 필요**합니다.
> - `-` (없음): 우리 프로젝트 소스에서 직접 import/호출하는 코드는 없으며, 다른 라이브러리가 내부적으로 사용 중임을 뜻합니다.

---

### 3-2. `Strategy` 5종 해석 및 실제 조치 방법

#### 1) `UPGRADE_PARENT` (초록 배지 — **최우선 권장**)
- **의미:** 취약점이 있는 건 하위 전이 의존성(`B`)이지만, `B`만 억지로 바꾸지 않고 **직접 선언한 상위 부모 라이브러리(`A`)를 같은 메이저 버전 라인 내에서 올렸을 때 안전한 `B`가 자연스럽게 따라오는 버전**을 시뮬레이션 + OSV 재검증으로 찾아낸 상태입니다.
- **왜 가장 안전한가?** 상위 라이브러리(`A`)가 공식적으로 호환성을 보장하는 조합으로 함께 올라가기 때문에 런타임 충돌(`NoSuchMethodError` 등) 위험이 가장 낮습니다.
- **조치 방법:** `pom.xml` 또는 `build.gradle`에서 `Target Component`(`A`)의 버전을 `Recommended` 버전으로 올리고 테스트합니다.
  - **Maven 예시:**
    ```xml
    <!-- Target Component가 org.springframework.boot:spring-boot-starter-web (2.5.0 -> 2.5.8) 인 경우 -->
    <dependency>
      <groupId>org.springframework.boot</groupId>
      <artifactId>spring-boot-starter-web</artifactId>
      <version>2.5.8</version>
    </dependency>
    ```
  - **Gradle 예시:**
    ```groovy
    implementation 'org.springframework.boot:spring-boot-starter-web:2.5.8'
    ```

#### 2) `OVERRIDE_SAFE` (초록 배지 — **안전하게 직접 업그레이드 가능**)
- **의미:**
  - 직접 의존성이거나, 상위 부모(`A`) 업그레이드만으로는 해결되지 않아 취약 라이브러리(`B`)의 버전을 직접 올려야 하는 경우입니다.
  - `sca-analyzer`가 현재 버전 JAR와 추천 버전 JAR를 직접 내려받아 **OSV 재검증 + `japicmp` 바이트코드 비교를 수행했고, Breaking Change가 없고 메이저 버전 변경도 없음(`PASS`)을 확인**했습니다.
- **조치 방법:**
  - **직접 선언된 라이브러리라면:** 기존 선언 버전을 `Recommended` 버전으로 수정합니다.
  - **전이 의존성이라면:** Maven `<dependencyManagement>` 또는 Gradle `constraints` / `implementation`으로 버전을 명시적으로 오버라이드합니다.
    - **Maven 예시 (`<dependencyManagement>` 또는 `<properties>`):**
      ```xml
      <dependencyManagement>
        <dependencies>
          <dependency>
            <groupId>com.fasterxml.jackson.core</groupId>
            <artifactId>jackson-databind</artifactId>
            <version>2.13.4.2</version>
          </dependency>
        </dependencies>
      </dependencyManagement>
      ```
    - **Gradle 예시:**
      ```groovy
      dependencies {
          constraints {
              implementation('com.fasterxml.jackson.core:jackson-databind:2.13.4.2') {
                  because 'SCA security fix (CVE-...)'
              }
          }
      }
      ```

#### 3) `OVERRIDE_BREAKING_WARNING` (빨강 배지 — **호환성 주의 후 적용**)
- **의미:** 취약점을 막기 위한 최소 안전 버전이 **메이저 버전 상승**(`1.x -> 2.x` 등)이거나, `japicmp` 바이트코드 비교 결과 **클래스/메서드 삭제·시그니처 변경 등 Breaking Change가 감지**된 상태입니다. (내부/shaded 패키지 포함 모든 변경 사항을 누락 없이 표시합니다.)
- **조치 방법:**
  1. **`Used in Source`** 컬럼을 먼저 확인합니다.
     - 빨간 **`BREAKING`** 태그가 붙은 파일이 있다면 해당 파일·줄번호의 코드를 먼저 수정한 뒤 버전을 올립니다.
     - 일반 파일명만 표시되거나 `-`라면 우리 소스가 깨진 API를 직접 호출하지는 않으므로, `Details`의 `Breaking Changes`를 참고해 버전을 올린 뒤 **전체 빌드 및 테스트**로 호환성을 확인합니다.

#### 4) `OVERRIDE_UNVERIFIED` (노랑 배지 — **직접 테스트 필요**)
- **의미:** 추천 안전 버전은 찾았지만, 아래 이유로 `japicmp` 바이트코드 검증이 수행되지 못했습니다.
  - `--no-compat` (`compatibilityCheckEnabled = false`) 옵션으로 검증을 끈 경우
  - 원격 저장소에서 현재 버전 또는 추천 버전 JAR 파일을 내려받지 못한 경우 (사내 전용 아티팩트, 네트워크 제한 등)
- **조치 방법:** 버전 변경 시 릴리즈 노트를 확인하고, 적용 후 테스트를 통해 정상 동작을 직접 확인합니다.

#### 5) `NO_FIX_AVAILABLE` (회색 배지 — **패치 미배포**)
- **의미:** 취약점은 공개되었으나, OSV 데이터베이스 기준으로 아직 공식 패치 버전(`fixed`)이 출시되지 않았거나 후보 버전에도 여전히 취약점이 남아 있습니다.
- **조치 방법:**
  1. 아래 `Vulnerability Findings`의 `ID`(CVE/GHSA), `Used in Source`, `Summary`를 확인해 우리 서비스에서 실제로 해당 취약 기능을 쓰는지 영향도를 판단합니다.
  2. 영향이 있다면 공식 권고안(설정 비활성화, 입력값 필터링 등 완화 조치)을 적용하거나 대체 라이브러리 전환을 검토합니다.

---

### 3-3. `Binary Compat` 값 해석

| 값 | 의미 |
| :--- | :--- |
| **`PASS`** | 현재 버전 JAR와 추천 버전 JAR를 `japicmp`로 비교했을 때 바이너리 호환성 깨짐이 없음 |
| **`BREAKING`** | 메서드/클래스 삭제·시그니처 변경 등 바이너리 비호환 변경이 감지됨 (`Used in Source` 및 `Breaking Changes` 확인 필수) |
| **`UNVERIFIED`** | 바이트코드 비교를 수행하지 않음 (호환성 검증 비활성 또는 JAR 다운로드 불가 시 표시) |

---

## 4. 섹션 2: `Vulnerability Findings` (상세 취약점 목록)

추천 조치의 근거가 되는 **개별 취약점 원본 목록**입니다.

| 컬럼명 | 의미 |
| :--- | :--- |
| **Severity** | CVSS v3.1 점수 기반 심각도 (아래 기준표 참고) |
| **ID** | 취약점 식별자 (CVE 번호 우선 표시, CVE가 없으면 GHSA ID 표시) |
| **Affected Component** | 취약점이 **실제 존재하는 라이브러리** (`groupId:artifactId:version`) |
| **Type** | `DIRECT` (프로젝트가 직접 선언), `TRANSITIVE` (다른 라이브러리가 끌어온 전이 의존성), `UNKNOWN` (그래프 정보 없음) |
| **Root Parent(s)** | `TRANSITIVE`일 때, 이 취약 라이브러리를 끌고 들어온 **우리 프로젝트의 직접 의존성(루트 부모)** |
| **Used in Source** | 해당 취약 라이브러리의 클래스를 직접 참조하고 있는 프로젝트 소스 파일명과 줄번호 (없으면 `-`) |
| **Fixed Versions** | OSV가 알려주는 패치된 버전 목록 |
| **Summary** | 취약점 요약 설명 (어떤 공격/버그인지) |

### 심각도(`Severity`) 기준 (CVSS v3.1)

| 배지 | CVSS 점수 | 우선순위 및 권고 대응 |
| :--- | :---: | :--- |
| **CRITICAL** (빨강) | `9.0 ~ 10.0` | **즉시 조치 권장** (원격 코드 실행 RCE, 인증 우회 등 치명적 위험) |
| **HIGH** (주황) | `7.0 ~ 8.9` | **우선 조치 권장** (다음 배포 전 패치 목표) |
| **MEDIUM** (노랑) | `4.0 ~ 6.9` | **계획적 조치** (정기 업데이트 시 반영, 노출 여부 확인) |
| **LOW** (파랑) | `0.1 ~ 3.9` | **참고/여유 시 조치** (실제 악용 조건이 까다롭거나 영향 미미) |
| **UNKNOWN** (회색) | 점수 미기재 | CVE/GHSA 원문을 확인해 자체 판단 |

---

## 5. 실무 조치 순서 (체크리스트)

리포트를 열었을 때 아래 순서대로 처리하면 가장 빠르고 안전합니다.

1. **1단계 (빠른 보안 개선):** `Verified Upgrade Recommendations`에서 **초록 배지(`UPGRADE_PARENT`, `OVERRIDE_SAFE`)** 중 `CRITICAL` / `HIGH` 취약점을 해결하는 항목부터 버전 반영 → 빌드 & 테스트
2. **2단계 (호환성 검토):** **빨강 배지(`OVERRIDE_BREAKING_WARNING`)** 항목의 **`Used in Source`** 컬럼을 확인해 `BREAKING` 표시 파일 수정 후 반영 → 통합 테스트
3. **3단계 (수동 확인):** **노랑/회색 배지(`OVERRIDE_UNVERIFIED`, `NO_FIX_AVAILABLE`)** 항목은 `Vulnerability Findings`의 `ID`, `Used in Source`, `Summary`를 확인해 실제 서비스 영향도 판단
4. **4단계 (재검사):** 조치 완료 후 다시 `mvn verify` 또는 `./gradlew build`를 실행해 해당 취약점이 리포트에서 사라졌는지 확인

---

## 6. 자주 묻는 질문 (FAQ)

### Q1. `Findings` 개수보다 `Recommendations` 개수가 훨씬 적은 이유는?
한 라이브러리(예: `jackson-databind:2.12.0`)에 CVE가 10개 발견되어도, 각각 따로 조치할 필요 없이 **10개 모두를 해결하는 가장 높은 최소 안전 버전으로 1번만 올리면 전부 해결**되기 때문입니다. `Recommendations`는 컴포넌트별로 자동 병합되어 `Resolves` 컬럼에 함께 해결되는 CVE 목록을 표시합니다.

### Q2. `UPGRADE_PARENT`인데 `Binary Compat`이 `UNVERIFIED`로 표시되는 이유는?
`UPGRADE_PARENT`는 상위 부모(`A`)가 POM 전용(`pom` 패키징, 예: Spring Boot starter)이라 비교할 클래스 JAR가 없거나 호환성 검증이 비활성화된 경우 `UNVERIFIED`로 표시될 수 있습니다.

### Q3. Spring Boot 프로젝트에서 `spring-boot-starter-*`가 `UPGRADE_PARENT`로 추천되면?
Spring Boot에서는 개별 starter에 `<version>`을 따로 적기보다 **`pom.xml`의 `<parent>` (`spring-boot-starter-parent`) 버전** 또는 **`build.gradle`의 `org.springframework.boot` 플러그인 버전**을 해당 패치 버전으로 올리는 것이 가장 깔끔합니다.

### Q4. 사내 내부 라이브러리나 테스트용 라이브러리가 자꾸 스캔 대상에 잡히면?
- 테스트 스코프(`<scope>test</scope>`, Gradle `testImplementation`)와 `<scope>system</scope>` 로컬 JAR는 기본적으로 이미 제외됩니다.
- 사내 공용 모듈(`com.mycompany.*` 등)은 `--exclude com.mycompany` (Maven CLI) 또는 `excludeGroupIdPrefixes = ['com.mycompany']` (Gradle) 옵션으로 제외하면 스캔 속도가 빨라지고 불필요한 외부 OSV 조회를 막을 수 있습니다.
