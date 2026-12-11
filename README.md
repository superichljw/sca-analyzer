# SCA Analyzer (`io.sca`)

Java/Spring Boot(**Maven & Gradle 공통**) 프로젝트의 의존성 또는 **CycloneDX SBOM**을 분석하여 오픈소스 보안 취약점(CVE/GHSA)을 진단하고, 단순 버전 목록 나열을 넘어 **실제 의존성 트리 시뮬레이션, 바이트코드 호환성 검증(`japicmp`), 그리고 내 프로젝트 소스에서 실제 사용 중인 파일(`Used in Source`) 추적까지 완료된 안전한 업그레이드 경로**를 제안하는 SCA(Software Composition Analysis) 도구입니다.

---

## 1. 개발 취지 (Why)

기존 무료 SBOM/취약점 도구들은 *"어떤 라이브러리에 취약점이 있다"*는 목록만 나열합니다. 실제 현업에서 조치할 때는 다음 두 가지 문제가 발생합니다.

1. **전이 의존성(Transitive Dependency) 충돌:** 직접 선언하지 않은 하위 라이브러리(`B`)의 버전만 강제로 올리면, 상위 부모 라이브러리(`A`)와 메서드 불일치(`NoSuchMethodError`) 등 런타임 충돌이 발생할 수 있습니다.
2. **수동 검증 비용:** 개발자가 직접 Maven Central을 뒤져 *"부모 `A`를 몇 버전으로 올려야 안전한 `B`가 따라오는지"*, *"단독 업그레이드 시 바이너리 호환성이 깨지지 않는지"*, *"내 소스 파일 중 어디서 이 라이브러리를 쓰고 있는지"* 확인해야 합니다.

`sca-analyzer`는 이 과정을 **1) 의존성 그래프 / SBOM 추출 및 역추적 → 2) OSV 배치 취약점 조회(번들 아티팩트 별칭 확장 포함) & 로컬 캐싱 → 3) 프로젝트 소스 사용 위치(`Used in Source`) 추적 + Maven Resolver 시뮬레이션 + `japicmp` 바이트코드 호환성 검증 → 4) JSON/Markdown/HTML 리포트 및 SBOM 원본(`sbom.json`) 생성** 파이프라인으로 자동화합니다.

---

## 2. 빌드 산출물 (`/dist`) 및 요구 환경

루트에서 `./gradlew clean build`를 실행하면 `collectDist` 태스크가 자동으로 실행되어 배포용 JAR 2종을 루트 **`dist/`** 폴더에 모아줍니다.

| `dist/` 파일명 | 용도 |
| :--- | :--- |
| **`dist/sca-analyzer-cli.jar`** | **Maven·Gradle·SBOM 통합 단일 실행형 JAR** (`libs/`에 1개만 복사해 빌드 연동 또는 CLI 단독 실행, `~/.m2` 설치 및 플러그인 불필요) |
| **`dist/sca-core.jar`** | Java 코드에서 직접 라이브러리로 import해 호출하는 코어 JAR |

### 요구 환경 (빌드 vs 외부 실행)

| 구분 | 최소 요구 버전 | 비고 |
| :--- | :--- | :--- |
| **이 레포에서 JAR 빌드 시** | Java 17+, Gradle 9.x | `./gradlew` 사용 시 Gradle 자동 다운로드 |
| **외부에서 `sca-analyzer-cli.jar` 실행 시** | **실행 JVM만 Java 17+** | 분석 대상 프로젝트는 **Java 8/11/17/21**, **Gradle 6~9**, **Maven 3.x+** 모두 가능 (Java 8/11 프로젝트 연동법은 5장 하단 참고) |
| **외부에서 `sca-core.jar` 직접 import 시** | Java 17+ | 호스트 앱 JVM에서 직접 로드 |

---

## 3. 전체 작동 플로우 (Execution Flow)

```mermaid
flowchart TD
    A["타 프로젝트 빌드 또는 CLI 실행<br/>(Maven / Gradle / 단독 CLI)"] --> B{"입력 자동 감지"}
    B -- "bom.json (--sbom)" --> C1["CycloneDxSbomParser<br/>CycloneDX JSON 파싱"]
    B -- "pom.xml (--pom)" --> C2["MavenPomExtractor<br/>pom.xml 직접 해석 (ModelBuilder+Aether)"]
    B -- "build.gradle(.kts) (--gradle)" --> C3["GradleProjectExtractor<br/>임시 init-script로 ./gradlew 의존성 트리 추출"]

    subgraph Stage1["Stage 1: 의존성 그래프 구축 & 역추적 (io.sca.core.sbom)"]
        C1 --> D["DependencyGraph<br/>양방향 그래프 구축 & BFS 루트 부모(A) 역추적"]
        C2 --> D
        C3 --> D
    end

    subgraph Stage2["Stage 2: 취약점 진단 & 캐싱 (io.sca.core.vuln)"]
        D --> E{"excludeGroupIdPrefixes<br/>내부 모듈 필터링"}
        E -- "제외" --> E1["스캔 제외 카운트"]
        E -- "대상" --> E2["BundledArtifactAliases<br/>번들 JAR 원본 모듈 PURL 확장<br/>(tomcat-embed-*, netty-all, jetty-all 등)"]
        E2 --> F{"FileVulnerabilityCache<br/>~/.my-sca/cache (TTL 12h)"}
        F -- "Cache Hit" --> H["VulnerabilityFinding 생성<br/>(CVE 중복 제거·CVSS·고정버전·루트부모)"]
        F -- "Cache Miss" --> G["OsvClient<br/>POST /v1/querybatch (500건 청크)<br/>+ GET /v1/vulns/{id} 병렬 보강"]
        G --> F
        G --> H
    end

    subgraph Stage3["Stage 3: 소스 사용 위치 추적, 안전 업그레이드 시뮬레이션 & 호환성 검증"]
        H --> S0["SourceUsageScanner<br/>취약 JAR 클래스 기준 프로젝트 소스(file:line) 탐색"]
        S0 --> I["UpgradeAdvisor<br/>컴포넌트별 다중 CVE 병합 & OSV 재검증"]
        I --> J{"전이 의존성 &<br/>루트 부모(A) 존재?"}
        J -- "Yes" --> K["Priority 1: MavenArtifactResolver<br/>같은 메이저 라인 내 부모(A) 시뮬레이션 + OSV 재검증"]
        K -- "안전한 B 포함 A 발견" --> L["UPGRADE_PARENT<br/>(루트 부모 A 업그레이드 추천)"]
        K -- "A로 해결 불가" --> M["Priority 2: B 직접 업그레이드 후보 선정 + OSV 재검증"]
        J -- "No (직접 의존성)" --> M
        M --> N["JapicmpCompatibilityChecker 바이트코드 비교<br/>+ SourceUsageScanner Breaking API 사용처 표기"]
        N -- "호환 PASS & 비-메이저" --> O["OVERRIDE_SAFE"]
        N -- "Breaking Change 또는 메이저 변경" --> P["OVERRIDE_BREAKING_WARNING<br/>(전체 변경 목록 + Used in Source 표기)"]
        N -- "검증 비활성 / JAR 없음" --> Q["OVERRIDE_UNVERIFIED"]
    end

    L --> R["ScaReport 생성<br/>(+ CycloneDxSbomSerializer SBOM JSON)"]
    O --> R
    P --> R
    Q --> R

    subgraph Stage4["Stage 4: 리포트·SBOM 파일 생성 & 빌드 게이트 (io.sca.core.report)"]
        R --> S["ReportWriters<br/>sca-report.{json,md,html} + sbom.json"]
        S --> T{"failOnSeverity 설정 초과?"}
        T -- "Yes" --> U["빌드 실패 (Exit Code 1)"]
        T -- "No" --> V["빌드 성공"]
    end
```

### JAR 실행 시 클래스 호출 흐름 (Class-level Call Flow)

`java -jar libs/sca-analyzer-cli.jar`를 실행하면 JAR 내부의 `META-INF/MANIFEST.MF`에 지정된 `Main-Class`부터 아래 순서대로 클래스들이 연쇄 호출됩니다.

1. **진입 및 옵션 파싱 — `io.sca.core.cli.ScaCli`**
   - `ScaCli.main(String[])` → `ScaCli.execute(...)`가 가장 먼저 실행됩니다.
   - `--pom`, `--gradle`, `--sbom`, `--out`, `--exclude`, `--fail-on` 등 CLI 인자를 파싱합니다.
   - 입력 옵션을 생략한 경우 현재 폴더에서 `target/bom.json` → `build/reports/bom.json` → `pom.xml` → `build.gradle(.kts)` 순으로 자동 탐지합니다.
   - 프로젝트 소스 루트(`--src`)도 자동 결정한 뒤 `ScaAnalyzer.builder()...build()`로 분석 엔진을 조립합니다.

2. **분석 오케스트레이션 시작 — `io.sca.core.ScaAnalyzer`**
   - `ScaAnalyzer` 생성 시 내부 구성요소(`CycloneDxSbomParser`, `OsvClient`, `FileVulnerabilityCache`, `VulnerabilityScanner`, `MavenArtifactResolver`, `JapicmpCompatibilityChecker`)를 초기화합니다.
   - 입력 유형에 따라 아래 3개 추출기 중 하나를 호출해 공통 모델인 `SbomParseResult`(컴포넌트 목록 + `DependencyGraph`)를 생성합니다.
     - **Maven (`analyzePom`):** `io.sca.core.sbom.MavenPomExtractor.extract(pomPath)` — Maven `ModelBuilder`와 Aether `RepositorySystem`으로 `<parent>`·BOM·전이 의존성 트리를 직접 해석
     - **Gradle (`analyzeGradle`):** `io.sca.core.sbom.GradleProjectExtractor.extract(dir, config)` — 임시 `--init-script`로 대상 프로젝트의 `./gradlew`를 호출해 `runtimeClasspath` 의존성 트리를 JSON으로 추출 후 파싱
     - **SBOM (`analyze`):** `io.sca.core.sbom.CycloneDxSbomParser.parse(stream)` — CycloneDX JSON 파싱 (원본 SBOM JSON 보존)
   - 추출된 관계 정보는 `io.sca.core.sbom.DependencyGraph`에 양방향 간선으로 저장되어, 이후 어떤 전이 라이브러리 `B`든 BFS로 직접 의존성 루트 부모 `A`를 역추적할 수 있습니다.

3. **취약점 진단 & 캐싱 — `io.sca.core.vuln.VulnerabilityScanner`**
   - `ScaAnalyzer.analyzeInternal(...)`이 `VulnerabilityScanner.scan(components, dependencyGraph)`을 호출합니다.
   - `excludeGroupIdPrefixes`에 해당하는 내부 모듈을 제외한 뒤, `BundledArtifactAliases`로 번들/리패키징 JAR(`tomcat-embed-core`, `tomcat-embed-websocket`, `tomcat-embed-el`, `netty-all`, `jetty-all`, `activemq-all`, `jaxrs-ri` 등)의 동일 버전 원본 모듈 PURL을 함께 확장합니다. (GHSA/OSV에 원본 모듈에만 등록되고 번들 아티팩트에는 누락된 CVE 미검출 방지)
   - 각 PURL(`pkg:maven/...`)로 `FileVulnerabilityCache` (`~/.my-sca/cache`, TTL 12시간)를 먼저 조회하고, 캐시에 없는 타겟만 `OsvClient.queryBatch(...)`로 묶어 Google OSV `/v1/querybatch`(500건 단위) + `/v1/vulns/{id}` 상세 조회 후 독립 캐싱합니다.
   - 확장 조회 결과는 CVE/ID 기준으로 중복 제거하여 원래 컴포넌트에 병합한 뒤, `DependencyGraph.classify(...)` / `findRootParents(...)`와 결합해 `VulnerabilityFinding` 목록을 생성합니다.

4. **프로젝트 소스 사용 위치 탐색 — `io.sca.core.compat.SourceUsageScanner`**
   - `ScaAnalyzer.enrichFindingsWithLibraryUsages(...)`가 취약점이 발견된 각 컴포넌트의 JAR를 `MavenArtifactResolver.resolveJar(...)`로 가져온 뒤 `SourceUsageScanner.findLibraryUsages(jarPath)`를 호출합니다.
   - 취약 JAR 내부의 `.class` / 패키지 목록을 인덱싱하고, 대상 프로젝트의 `src/main/{java,kotlin,groovy}` 소스 파일을 스캔해 직접 `import`/사용 중인 파일명과 줄번호(`SourceUsage`)를 각 `VulnerabilityFinding`에 부착합니다.

5. **안전 업그레이드 시뮬레이션 & 호환성 검증 — `io.sca.core.resolver.UpgradeAdvisor`**
   - `UpgradeAdvisor.recommend(enrichedFindings)`가 같은 라이브러리의 다중 CVE를 하나로 묶고 `VersionUtils.computeMinimumSafeVersion(...)`으로 최소 안전 버전을 계산합니다.
   - **Priority 1 (`UPGRADE_PARENT`):** 전이 의존성이면 `MavenArtifactResolver.listAvailableVersions(...)`와 `resolveTransitiveDependencies(...)`로 같은 메이저 라인 내 상위 부모(`A`) 버전들을 시뮬레이션하고, `VulnerabilityScanner.checkCandidates(...)`로 OSV 취약점 0건 여부를 재검증합니다.
   - **Priority 2 (`OVERRIDE_*`):** 직접 의존성이거나 부모 업그레이드로 해결 불가 시 `B` 자체의 OSV-clean 후보 버전을 선택한 뒤, `MavenArtifactResolver.resolveJar(...)`로 기존/후보 JAR를 내려받아 `JapicmpCompatibilityChecker.check(...)`로 바이트코드 호환성을 비교합니다.
   - 이어서 `SourceUsageScanner.enrichCompatibilityResult(...)`가 깨진 클래스/메서드(`Breaking Changes`)를 프로젝트 소스가 직접 호출 중인지 탐색해 `breakingApi = true`(`BREAKING` 태그)로 표기합니다(모든 취약점 및 Breaking Change는 임의 제외 없이 보존).
   - `CycloneDxSbomSerializer.toJson(parsed)`로 원본 SBOM JSON(`--sbom` 입력 시 원문 그대로, `--pom`/`--gradle` 입력 시 표준 CycloneDX 1.5 JSON 직렬화)을 함께 담아 `ScaReport` 객체로 반환합니다.

6. **리포트·SBOM 생성 및 종료 코드 판정 — `io.sca.core.report.ReportWriters` & `ScaCli`**
   - `ScaCli`가 `ReportWriters.writeAll(report, outputDir, formats)`를 호출해 `JsonReportGenerator`(`sca-report.json`), `MarkdownReportGenerator`(`sca-report.md`), `HtmlReportGenerator`(`sca-report.html`), `SbomReportGenerator`(`sbom.json`)로 4종 파일을 출력합니다.
   - 콘솔에 추천 업그레이드 요약과 `Used in Source` 목록, 리포트/SBOM 파일 경로를 출력합니다.
   - 마지막으로 `--fail-on <severity>` 기준 이상 취약점이 있으면 종료 코드 `1`(빌드 실패), 없으면 `0`(성공)으로 종료합니다.

---

### 업그레이드 추천 전략 (`UpgradeStrategy`)

| 전략 | 의미 |
| :--- | :--- |
| `UPGRADE_PARENT` | (최우선) 전이 의존성 `B` 대신 직접 선언한 루트 부모 `A`를 같은 메이저 버전 라인 내에서 가장 가까운 안전 버전으로 업그레이드 |
| `OVERRIDE_SAFE` | `B`의 최소 안전 버전을 OSV 재검증 + `japicmp`로 검증한 결과 바이너리 호환성 이상 없음 |
| `OVERRIDE_BREAKING_WARNING` | `B` 업그레이드 시 메서드/클래스 삭제 등 Breaking Change 또는 메이저 버전 상승 감지 (전체 변경 목록 및 `Used in Source` 컬럼 제공) |
| `OVERRIDE_UNVERIFIED` | 호환성 검증이 비활성화되었거나 원격 저장소에서 JAR를 받지 못해 검증 미완료 |
| `NO_FIX_AVAILABLE` | OSV 데이터베이스에 아직 취약점이 없는 패치 버전이 공개되지 않음 |

---

## 4. JAR 파일 빌드 방법

```bash
# 전체 빌드 + 테스트 + dist/ 폴더에 배포용 JAR 2종 자동 복사
./gradlew clean build

# (선택) 실제 Google OSV API + Maven Central 대상 라이브 통합 테스트 실행
./gradlew test -Dsca.live.tests=true
```

---

## 5. 타 프로젝트에서 사용하는 방법 (단일 JAR 1개로 Maven & Gradle 모두 지원)

**`dist/sca-analyzer-cli.jar` 파일 1개만** 타 프로젝트의 `libs/`에 복사하면 Maven이든 Gradle이든 별도 설치·플러그인 없이 바로 동작합니다.

### 방법 1: 터미널에서 바로 단독 실행 (Maven / Gradle / SBOM 자동 감지)

```bash
# 현재 프로젝트 폴더에서 실행 (pom.xml, build.gradle(.kts), bom.json 자동 감지)
java -jar libs/sca-analyzer-cli.jar

# 명시적으로 지정할 때
java -jar libs/sca-analyzer-cli.jar --pom pom.xml
java -jar libs/sca-analyzer-cli.jar --gradle .
java -jar libs/sca-analyzer-cli.jar --sbom build/reports/bom.json --src .
```

---

### 방법 2: Maven 프로젝트 — `mvn verify` 시 자동 검사

#### 1) JAR 파일 복사
`dist/sca-analyzer-cli.jar` → 타 프로젝트 `libs/` 폴더

#### 2) `pom.xml`에 추가 (`exec-maven-plugin:3.1.0`은 Maven 3.2.5+ 호환)

```xml
<build>
  <plugins>
    <plugin>
      <groupId>org.codehaus.mojo</groupId>
      <artifactId>exec-maven-plugin</artifactId>
      <version>3.1.0</version>
      <executions>
        <execution>
          <id>sca-check</id>
          <phase>verify</phase>
          <goals>
            <goal>exec</goal>
          </goals>
          <configuration>
            <executable>java</executable>
            <arguments>
              <argument>-jar</argument>
              <argument>${project.basedir}/libs/sca-analyzer-cli.jar</argument>
              <argument>--pom</argument>
              <argument>${project.basedir}/pom.xml</argument>
              <argument>--out</argument>
              <argument>${project.build.directory}/sca-reports</argument>
              <!-- (선택) 내부 모듈 제외: <argument>--exclude</argument><argument>com.mycompany.internal</argument> -->
              <!-- (선택) 기준 심각도 이상 빌드 실패: <argument>--fail-on</argument><argument>HIGH</argument> -->
            </arguments>
          </configuration>
        </execution>
      </executions>
    </plugin>
  </plugins>
</build>
```

#### 3) 실행
```bash
mvn verify
# 리포트 및 SBOM 생성 경로: target/sca-reports/{sca-report.html,sca-report.json,sca-report.md,sbom.json}
```

---

### 방법 3: Gradle 프로젝트 — `./gradlew build` 시 자동 검사

별도 Gradle 플러그인 설치나 버전 호환 걱정 없이 **동일한 단일 JAR 1개**로 Groovy DSL(`build.gradle`)과 Kotlin DSL(`build.gradle.kts`), 멀티모듈 프로젝트 모두 동작합니다.

#### 1) JAR 파일 복사
`dist/sca-analyzer-cli.jar` → 타 프로젝트 `libs/` 폴더

#### 2) `build.gradle` (Groovy DSL)에 추가

```groovy
tasks.register('scaCheck', Exec) {
    group = 'verification'
    description = 'Runs SCA vulnerability & safe-upgrade analysis'
    commandLine 'java', '-jar', "${rootDir}/libs/sca-analyzer-cli.jar",
            '--gradle', "${projectDir}",
            '--out', "${layout.buildDirectory.dir('reports/sca').get().asFile}"
            // (선택) 내부 모듈 제외: '--exclude', 'com.mycompany.internal'
            // (선택) 기준 심각도 이상 빌드 실패: '--fail-on', 'HIGH'
}

tasks.named('build') {
    finalizedBy('scaCheck')
}
```

> **Kotlin DSL (`build.gradle.kts`) 예시:**
> ```kotlin
> tasks.register<Exec>("scaCheck") {
>     group = "verification"
>     description = "Runs SCA vulnerability & safe-upgrade analysis"
>     commandLine(
>         "java", "-jar", "${rootDir}/libs/sca-analyzer-cli.jar",
>         "--gradle", projectDir.absolutePath,
>         "--out", layout.buildDirectory.dir("reports/sca").get().asFile.absolutePath
>     )
> }
> tasks.named("build") { finalizedBy("scaCheck") }
> ```

#### 3) 실행
```bash
./gradlew build
# 또는 단독 실행: ./gradlew scaCheck
# 리포트 및 SBOM 생성 경로: build/reports/sca/{sca-report.html,sca-report.json,sca-report.md,sbom.json}
```

---

### Java 17 미만(Java 8 / 11) 프로젝트에서 실행하는 방법

`sca-analyzer-cli.jar`는 Java 17 바이트코드로 컴파일되어 있으므로, **분석 대상 프로젝트가 Java 8 또는 Java 11(예: Spring Boot 2.x)** 인 상태에서 그대로 `<executable>java</executable>`를 실행하면 `UnsupportedClassVersionError`가 발생할 수 있습니다.

이 경우 **프로젝트 빌드는 기존 Java 8/11 그대로 유지하면서, SCA CLI 실행 파일만 PC/서버에 설치된 Java 17+ 경로로 지정**하면 정상 동작합니다.

#### 1) 내 PC에 설치된 Java 17 경로 확인
```bash
# macOS
/usr/libexec/java_home -v 17
# 예: /Users/<user>/Library/Java/JavaVirtualMachines/corretto-17.0.18/Contents/Home
# -> 실행 파일: <위 경로>/bin/java

# Linux
update-alternatives --list java   # 또는 which java

# Windows (PowerShell / CMD)
where java
# 예: C:\Program Files\Java\jdk-17\bin\java.exe
```

#### 2) Maven (`pom.xml`) — Java 17 경로 지정

**(A) 개인 로컬에서 바로 지정하는 방법** (`pom.xml`에 내 PC의 JDK 17 경로를 직접 입력 — IntelliJ Maven 버튼/`mvn verify` 그대로 클릭해서 실행 가능)
```xml
<configuration>
  <!-- 1)에서 확인한 본인 PC의 Java 17 실행 파일 경로 직접 입력 -->
  <executable>/Users/<user>/Library/Java/JavaVirtualMachines/corretto-17.0.18/Contents/Home/bin/java</executable>
  <!-- Windows 예시: <executable>C:\Program Files\Java\jdk-17\bin\java.exe</executable> -->
  <arguments>
    <argument>-jar</argument>
    <argument>${project.basedir}/libs/sca-analyzer-cli.jar</argument>
    <argument>--pom</argument>
    <argument>${project.basedir}/pom.xml</argument>
    <argument>--out</argument>
    <argument>${project.build.directory}/sca-reports</argument>
  </arguments>
</configuration>
```
> 개인 PC 경로가 들어가므로 팀 공용 저장소에 커밋하기 전에는 (B) 프로퍼티 방식을 권장합니다.

**(B) 팀 공용 / CI에서 프로퍼티로 지정하는 방법**
`pom.xml`에 개인 경로를 하드코딩하지 않고 `${sca.java}` 프로퍼티를 두면 기본은 `java`를 쓰고, Java 8/11 환경에서만 실행 시 경로를 덮어쓸 수 있습니다.
```xml
<properties>
  <sca.java>java</sca.java>
</properties>
```
```xml
<configuration>
  <executable>${sca.java}</executable>
  <arguments>
    <argument>-jar</argument>
    <argument>${project.basedir}/libs/sca-analyzer-cli.jar</argument>
    ...
  </arguments>
</configuration>
```
```bash
# 실행 시 Java 17 경로 전달
./mvnw verify -Dsca.java=/path/to/jdk-17/bin/java
```
> **참고 (구버전 Maven 3.6.3 미만 프로젝트):** `exec-maven-plugin`은 반드시 **`3.1.0`**(Maven 3.2.5+ 지원) 또는 **`3.0.0`**(Maven 3.0+ 지원)을 사용하세요. (`3.5.0`은 Maven 3.6.3 이상을 요구합니다.)

#### 3) Gradle (`build.gradle`) — Java 17 경로 지정

**(A) 개인 로컬에서 바로 지정하는 방법**
```groovy
tasks.register('scaCheck', Exec) {
    // 1)에서 확인한 본인 PC의 Java 17 실행 파일 경로 직접 입력
    commandLine '/Users/<user>/Library/Java/JavaVirtualMachines/corretto-17.0.18/Contents/Home/bin/java',
            '-jar', "${rootDir}/libs/sca-analyzer-cli.jar",
            '--gradle', "${projectDir}",
            '--out', "${layout.buildDirectory.dir('reports/sca').get().asFile}"
}
```

**(B) 팀 공용 / CI에서 프로퍼티로 지정하는 방법**
```groovy
def scaJava = project.findProperty('scaJava') ?: 'java'

tasks.register('scaCheck', Exec) {
    commandLine scaJava, '-jar', "${rootDir}/libs/sca-analyzer-cli.jar",
            '--gradle', "${projectDir}",
            '--out', "${layout.buildDirectory.dir('reports/sca').get().asFile}"
}
```
```bash
# 실행 시 Java 17 경로 전달
./gradlew build -PscaJava=/path/to/jdk-17/bin/java
```

#### 4) 터미널 단독 실행 (가장 간단한 방법)
빌드 스크립트를 전혀 수정하지 않고, 프로젝트 루트에서 Java 17로 바로 실행해도 됩니다.
```bash
# macOS
"$(/usr/libexec/java_home -v 17)/bin/java" -jar libs/sca-analyzer-cli.jar

# Linux / Windows
/path/to/jdk-17/bin/java -jar libs/sca-analyzer-cli.jar
```

---

### 방법 4: Java 코드에서 단독 JAR(`sca-core`) 직접 import 호출

`dist/sca-core.jar`를 타 프로젝트의 라이브러리로 추가해 Java 코드에서 직접 호출할 수 있습니다. (호스트 프로젝트 Java 17+ 필요)

```java
import io.sca.core.ScaAnalyzer;
import io.sca.core.model.ScaReport;
import io.sca.core.report.ReportFormat;
import io.sca.core.report.ReportWriters;

import java.nio.file.Path;
import java.util.List;

ScaAnalyzer analyzer = ScaAnalyzer.builder()
        .excludeGroupIdPrefix("com.mycompany.internal")
        .simulationEnabled(true)
        .compatibilityCheckEnabled(true)
        .cacheEnabled(true)
        .build();

// Maven / Gradle / CycloneDX SBOM 중 원하는 방식으로 호출
ScaReport report = analyzer.analyzePom(Path.of("pom.xml"));
// ScaReport report = analyzer.analyzeGradle(Path.of("."));
// ScaReport report = analyzer.analyze(Path.of("build/reports/bom.json"));

ReportWriters.writeAll(
        report,
        Path.of("build/reports/sca"),
        List.of(ReportFormat.JSON, ReportFormat.MARKDOWN, ReportFormat.HTML, ReportFormat.SBOM)
);
```

---

## 6. CLI 옵션 레퍼런스

| 옵션 | 기본값 | 설명 |
| :--- | :--- | :--- |
| `--pom <path>` | 자동 감지 | Maven `pom.xml` 직접 분석 (`parent`/`BOM`/전이 의존성 해석) |
| `--gradle <dir\|file>` | 자동 감지 | Gradle 프로젝트 직접 분석 (`./gradlew` 임시 init-script, 단일/멀티모듈 지원) |
| `--gradle-config <name>` | `runtimeClasspath` | Gradle 분석 대상 configuration (`compileClasspath` 자동 폴백) |
| `--sbom <path>` | 자동 감지 | CycloneDX JSON SBOM 파일 직접 분석 |
| `--src <dir>` | 자동 감지 | 취약 라이브러리 및 Breaking API 사용 위치를 찾을 프로젝트 소스 루트 |
| `--out <dir>` | `target/sca-reports` / `build/reports/sca` / `sca-reports` | 리포트 및 SBOM(`sbom.json`) 생성 디렉토리 |
| `--formats <csv>` | `json,markdown,html,sbom` | 생성할 출력 형식 (`sbom`은 CycloneDX 1.5 JSON `sbom.json` 출력) |
| `--exclude <csv>` | 없음 | OSV 외부 조회에서 제외할 내부 groupId 접두사 |
| `--repo <url>` | Maven Central 기본 포함 | 추가 원격 Maven 저장소 URL (반복 가능) |
| `--fail-on <severity>` | 미설정 | 지정 심각도(`CRITICAL`/`HIGH`/`MEDIUM`/`LOW`) 이상 발견 시 종료 코드 1 |
| `--no-simulation` | 활성화 | 상위 부모 업그레이드 시뮬레이션 비활성화 |
| `--no-compat` | 활성화 | `japicmp` JAR 바이트코드 호환성 검증 비활성화 |
| `--no-cache` / `--cache-dir <dir>` | 활성화 / `~/.my-sca/cache` | 로컬 OSV 캐시 제어 (TTL 12h) |
| `--local-repo <dir>` | `~/.m2/repository` | 로컬 Maven 저장소 경로 |
| `--osv-url <url>` | Google OSV 공식 URL | 커스텀 OSV querybatch API URL |
| `--skip` | - | 실행 건너뛰기 (종료 코드 0) |

---

## 7. 리포트 결과 해석 가이드

생성된 `sca-report.html` / `sca-report.md` / `sca-report.json` / `sbom.json`의 각 항목(`Strategy`, `Binary Compat`, `Used in Source`, `Severity`, `Breaking Changes` 등) 해석과 실무 조치 순서는 **[REPORT_GUIDE.md](REPORT_GUIDE.md)**에 상세히 정리되어 있습니다.

---

## 8. 작업 이력

단계별 상세 구현 및 검증 내역은 [WORKLOG.md](WORKLOG.md)에서 확인할 수 있습니다.
