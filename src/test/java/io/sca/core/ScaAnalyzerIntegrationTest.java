package io.sca.core;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import io.sca.core.model.DependencyType;
import io.sca.core.model.ScaReport;
import io.sca.core.model.Severity;
import io.sca.core.model.UpgradeRecommendation;
import io.sca.core.model.UpgradeStrategy;
import io.sca.core.model.VulnerabilityFinding;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import org.junit.jupiter.api.io.TempDir;

import javax.tools.JavaCompiler;
import javax.tools.ToolProvider;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.jar.JarEntry;
import java.util.jar.JarOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * End-to-end integration tests exercising the complete 3-stage SCA pipeline:
 * Stage 1 (CycloneDX SBOM parsing + dependency graph reverse lookup)
 * -> Stage 2 (Google OSV batch API + detail hydration + local file cache + groupId exclusion)
 * -> Stage 3 (Maven Resolver transitive simulation + japicmp JAR bytecode compatibility check).
 */
class ScaAnalyzerIntegrationTest {

    private HttpServer mockServer;

    @AfterEach
    void tearDown() {
        if (mockServer != null) {
            mockServer.stop(0);
            mockServer = null;
        }
    }

    @Test
    void fullPipelineIntegrationWithEmbeddedOsvAndMavenRepository(@TempDir Path tempDir) throws IOException {
        Path repoRoot = tempDir.resolve("remote-maven-repo");
        populateSampleMavenRepo(repoRoot, tempDir.resolve("build-jars"));

        mockServer = startEmbeddedOsvAndMavenServer(repoRoot);
        int port = mockServer.getAddress().getPort();
        String osvUrl = "http://127.0.0.1:" + port + "/v1/querybatch";
        String mavenUrl = "http://127.0.0.1:" + port + "/maven2/";

        ScaAnalyzer analyzer = ScaAnalyzer.builder()
                .repositories(List.of(RepositoryConfig.of("embedded-maven", mavenUrl)))
                .osvApiUrl(osvUrl)
                .excludeGroupIdPrefix("com.mycompany.internal")
                .cacheDirectory(tempDir.resolve("sca-cache"))
                .localMavenRepository(tempDir.resolve("local-m2"))
                .simulationEnabled(true)
                .compatibilityCheckEnabled(true)
                .build();

        ScaReport report;
        try (InputStream sbomStream = getClass().getResourceAsStream("/sample-bom.json")) {
            assertNotNull(sbomStream, "sample-bom.json resource must exist");
            report = analyzer.analyze(sbomStream);
        }

        // Verify Stage 1 & Stage 2 summary metrics
        assertEquals("payment-service", report.projectName());
        assertEquals("1.0.0", report.projectVersion());
        assertEquals(6, report.totalComponents());
        assertEquals(5, report.scannedComponents());
        assertEquals(1, report.excludedComponents());
        assertTrue(report.hasVulnerabilities());
        assertEquals(2, report.findings().size());

        // Verify Stage 2 findings + reverse dependency tracing
        VulnerabilityFinding log4jFinding = report.findings().stream()
                .filter(f -> "org.apache.logging.log4j:log4j-core".equals(f.affectedComponent().groupArtifact()))
                .findFirst()
                .orElseThrow();
        assertEquals("CVE-2021-44228", log4jFinding.displayId());
        assertEquals(Severity.CRITICAL, log4jFinding.severity());
        assertEquals(DependencyType.TRANSITIVE, log4jFinding.dependencyType());
        assertEquals(1, log4jFinding.rootParents().size());
        assertEquals("org.springframework.boot:spring-boot-starter-log4j2:2.5.0",
                log4jFinding.rootParents().get(0).gav());

        VulnerabilityFinding springWebFinding = report.findings().stream()
                .filter(f -> "org.springframework:spring-web".equals(f.affectedComponent().groupArtifact()))
                .findFirst()
                .orElseThrow();
        assertEquals("CVE-2022-22965", springWebFinding.displayId());
        assertEquals(Severity.CRITICAL, springWebFinding.severity());
        assertEquals(DependencyType.DIRECT, springWebFinding.dependencyType());
        assertTrue(springWebFinding.rootParents().isEmpty());

        // Verify Stage 3 recommendations
        assertEquals(2, report.recommendations().size());

        // Priority 1: Transitive log4j-core@2.14.1 -> UPGRADE_PARENT spring-boot-starter-log4j2 (2.5.0 -> 2.5.9)
        UpgradeRecommendation log4jRec = report.recommendations().stream()
                .filter(r -> "org.apache.logging.log4j:log4j-core".equals(r.vulnerableComponent().groupArtifact()))
                .findFirst()
                .orElseThrow();
        assertEquals(UpgradeStrategy.UPGRADE_PARENT, log4jRec.strategy());
        assertEquals("org.springframework.boot:spring-boot-starter-log4j2", log4jRec.targetGroupArtifact());
        assertEquals("2.5.0", log4jRec.currentVersion());
        assertEquals("2.5.9", log4jRec.recommendedVersion());
        assertTrue(log4jRec.binaryCompatible());
        assertTrue(log4jRec.compatibilityResult().checked());

        // Priority 2: Direct spring-web@5.3.17 -> OVERRIDE_SAFE (5.3.17 -> 5.3.18) verified by japicmp
        UpgradeRecommendation springRec = report.recommendations().stream()
                .filter(r -> "org.springframework:spring-web".equals(r.vulnerableComponent().groupArtifact()))
                .findFirst()
                .orElseThrow();
        assertEquals(UpgradeStrategy.OVERRIDE_SAFE, springRec.strategy());
        assertEquals("org.springframework:spring-web", springRec.targetGroupArtifact());
        assertEquals("5.3.17", springRec.currentVersion());
        assertEquals("5.3.18", springRec.recommendedVersion());
        assertTrue(springRec.binaryCompatible());
        assertTrue(springRec.compatibilityResult().checked());
        assertTrue(springRec.compatibilityResult().breakingChanges().isEmpty());
        assertFalse(report.hasBreakingRecommendations());
    }

    @Test
    void fullPipelineDetectsBreakingOverrideWarningWithRealJapicmp(@TempDir Path tempDir) throws IOException {
        Path repoRoot = tempDir.resolve("remote-maven-repo");
        Path workDir = tempDir.resolve("build-jars");

        // Publish legacy-lib:1.0.0 (has parseLegacy) and 1.1.0 (removes parseLegacy -> bytecode breaking change!)
        byte[] oldJar = compileClassToJarBytes(workDir.resolve("legacy-1.0.0"), "demo.LegacyParser", """
                package demo;
                public class LegacyParser {
                    public String parseLegacy(String raw) { return raw; }
                }
                """);
        byte[] breakingJar = compileClassToJarBytes(workDir.resolve("legacy-1.1.0"), "demo.LegacyParser", """
                package demo;
                public class LegacyParser {
                    public String parseV2(String raw) { return raw; }
                }
                """);

        publishArtifact(repoRoot, "com.example", "legacy-lib", "1.0.0", simplePom("com.example", "legacy-lib", "1.0.0", ""), oldJar);
        publishArtifact(repoRoot, "com.example", "legacy-lib", "1.1.0", simplePom("com.example", "legacy-lib", "1.1.0", ""), breakingJar);
        publishMetadata(repoRoot, "com.example", "legacy-lib", List.of("1.0.0", "1.1.0"));

        mockServer = startEmbeddedOsvAndMavenServer(repoRoot);
        int port = mockServer.getAddress().getPort();

        Path sbomFile = tempDir.resolve("breaking-bom.json");
        Files.writeString(sbomFile, """
                {
                  "bomFormat": "CycloneDX",
                  "specVersion": "1.5",
                  "metadata": {
                    "component": {
                      "type": "application",
                      "bom-ref": "pkg:maven/com.mycompany/demo@1.0.0",
                      "group": "com.mycompany",
                      "name": "demo",
                      "version": "1.0.0",
                      "purl": "pkg:maven/com.mycompany/demo@1.0.0"
                    }
                  },
                  "components": [
                    {
                      "type": "library",
                      "bom-ref": "pkg:maven/com.example/legacy-lib@1.0.0",
                      "group": "com.example",
                      "name": "legacy-lib",
                      "version": "1.0.0",
                      "purl": "pkg:maven/com.example/legacy-lib@1.0.0"
                    }
                  ],
                  "dependencies": [
                    {
                      "ref": "pkg:maven/com.mycompany/demo@1.0.0",
                      "dependsOn": ["pkg:maven/com.example/legacy-lib@1.0.0"]
                    }
                  ]
                }
                """);

        ScaAnalyzer analyzer = ScaAnalyzer.builder()
                .repositories(List.of(RepositoryConfig.of("embedded-maven", "http://127.0.0.1:" + port + "/maven2/")))
                .osvApiUrl("http://127.0.0.1:" + port + "/v1/querybatch")
                .cacheDirectory(tempDir.resolve("cache"))
                .localMavenRepository(tempDir.resolve("m2"))
                .build();

        ScaReport report = analyzer.analyze(sbomFile);
        assertEquals(1, report.recommendations().size());
        UpgradeRecommendation rec = report.recommendations().get(0);
        assertEquals(UpgradeStrategy.OVERRIDE_BREAKING_WARNING, rec.strategy());
        assertFalse(rec.binaryCompatible());
        assertTrue(report.hasBreakingRecommendations());
        assertTrue(rec.compatibilityResult().breakingChanges().stream()
                .anyMatch(msg -> msg.contains("METHOD_REMOVED") && msg.contains("parseLegacy")));
    }

    /**
     * Live integration test against real Google OSV API and Maven Central.
     * Run explicitly with: {@code ./gradlew test -Dsca.live.tests=true}
     */
    @Test
    @EnabledIfSystemProperty(named = "sca.live.tests", matches = "true")
    void liveEndToEndAnalysisAgainstRealOsvAndMavenCentral(@TempDir Path tempDir) throws IOException {
        ScaAnalyzer analyzer = ScaAnalyzer.builder()
                .excludeGroupIdPrefix("com.mycompany.internal")
                .cacheDirectory(tempDir.resolve("live-cache"))
                .localMavenRepository(tempDir.resolve("live-m2"))
                .simulationEnabled(true)
                .compatibilityCheckEnabled(true)
                .build();

        ScaReport report;
        try (InputStream sbomStream = getClass().getResourceAsStream("/sample-bom.json")) {
            assertNotNull(sbomStream);
            report = analyzer.analyze(sbomStream);
        }

        assertEquals(6, report.totalComponents());
        assertEquals(5, report.scannedComponents());
        assertEquals(1, report.excludedComponents());
        assertTrue(report.hasVulnerabilities(), "Expected real vulnerabilities for log4j-core@2.14.1 and spring-web@5.3.17");

        // log4j-core@2.14.1 should be detected with Log4Shell and have a recommendation
        assertTrue(report.findings().stream()
                .anyMatch(f -> "org.apache.logging.log4j:log4j-core".equals(f.affectedComponent().groupArtifact())
                        && f.aliases().contains("CVE-2021-44228")));
        assertTrue(report.recommendations().stream()
                .anyMatch(r -> "org.apache.logging.log4j:log4j-core".equals(r.vulnerableComponent().groupArtifact())
                        && r.recommendedVersion() != null));

        // spring-web@5.3.17 should be detected and recommended for upgrade
        assertTrue(report.findings().stream()
                .anyMatch(f -> "org.springframework:spring-web".equals(f.affectedComponent().groupArtifact())));
        assertTrue(report.recommendations().stream()
                .anyMatch(r -> "org.springframework:spring-web".equals(r.vulnerableComponent().groupArtifact())
                        && r.recommendedVersion() != null));
    }

    private void populateSampleMavenRepo(Path repoRoot, Path workDir) throws IOException {
        // log4j-core versions: 2.14.1, 2.17.0, 2.17.1
        byte[] log4jJar = compileClassToJarBytes(workDir.resolve("log4j"), "org.apache.logging.log4j.core.Logger", """
                package org.apache.logging.log4j.core;
                public class Logger {
                    public void info(String msg) {}
                }
                """);
        for (String v : List.of("2.14.1", "2.17.0", "2.17.1")) {
            publishArtifact(repoRoot, "org.apache.logging.log4j", "log4j-core", v,
                    simplePom("org.apache.logging.log4j", "log4j-core", v, ""), log4jJar);
        }
        publishMetadata(repoRoot, "org.apache.logging.log4j", "log4j-core", List.of("2.14.1", "2.17.0", "2.17.1"));

        // spring-boot-starter-log4j2 versions:
        // 2.5.0 -> log4j-core 2.14.1
        // 2.5.8 -> log4j-core 2.17.0 (still < 2.17.1)
        // 2.5.9 -> log4j-core 2.17.1 (closest safe!)
        // 2.5.15 -> log4j-core 2.17.1
        byte[] starterJar = compileClassToJarBytes(workDir.resolve("starter"), "org.springframework.boot.log4j2.StarterMarker", """
                package org.springframework.boot.log4j2;
                public class StarterMarker {
                    public String id() { return "starter"; }
                }
                """);
        Map<String, String> starterToLog4j = Map.of(
                "2.5.0", "2.14.1",
                "2.5.8", "2.17.0",
                "2.5.9", "2.17.1",
                "2.5.15", "2.17.1"
        );
        for (Map.Entry<String, String> e : starterToLog4j.entrySet()) {
            String depXml = """
                    <dependencies>
                      <dependency>
                        <groupId>org.apache.logging.log4j</groupId>
                        <artifactId>log4j-core</artifactId>
                        <version>%s</version>
                      </dependency>
                    </dependencies>
                    """.formatted(e.getValue());
            publishArtifact(repoRoot, "org.springframework.boot", "spring-boot-starter-log4j2", e.getKey(),
                    simplePom("org.springframework.boot", "spring-boot-starter-log4j2", e.getKey(), depXml), starterJar);
        }
        publishMetadata(repoRoot, "org.springframework.boot", "spring-boot-starter-log4j2",
                List.of("2.5.0", "2.5.8", "2.5.9", "2.5.15"));

        // spring-web versions: 5.3.17 (old) -> 5.3.18 (binary compatible minor patch)
        byte[] springWebOld = compileClassToJarBytes(workDir.resolve("spring-5.3.17"), "org.springframework.web.WebClient", """
                package org.springframework.web;
                public class WebClient {
                    public String fetch(String url) { return url; }
                }
                """);
        byte[] springWebSafe = compileClassToJarBytes(workDir.resolve("spring-5.3.18"), "org.springframework.web.WebClient", """
                package org.springframework.web;
                public class WebClient {
                    public String fetch(String url) { return url; }
                    public String fetchSafely(String url) { return url; }
                }
                """);
        publishArtifact(repoRoot, "org.springframework", "spring-web", "5.3.17",
                simplePom("org.springframework", "spring-web", "5.3.17", ""), springWebOld);
        publishArtifact(repoRoot, "org.springframework", "spring-web", "5.3.18",
                simplePom("org.springframework", "spring-web", "5.3.18", ""), springWebSafe);
        publishMetadata(repoRoot, "org.springframework", "spring-web", List.of("5.3.17", "5.3.18"));
    }

    private HttpServer startEmbeddedOsvAndMavenServer(Path mavenRepoRoot) throws IOException {
        ObjectMapper mapper = new ObjectMapper();
        Map<String, String> vulnDetails = new HashMap<>();
        vulnDetails.put("GHSA-jfh8-c2jp-5v3q", """
                {
                  "id": "GHSA-jfh8-c2jp-5v3q",
                  "aliases": ["CVE-2021-44228"],
                  "summary": "Remote code injection in Log4j",
                  "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"}],
                  "affected": [{
                    "package": {"ecosystem": "Maven", "name": "org.apache.logging.log4j:log4j-core"},
                    "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "2.0-beta9"}, {"fixed": "2.17.1"}]}]
                  }]
                }
                """);
        vulnDetails.put("GHSA-36p3-wjmg-h94x", """
                {
                  "id": "GHSA-36p3-wjmg-h94x",
                  "aliases": ["CVE-2022-22965"],
                  "summary": "Spring Framework RCE via Data Binding (Spring4Shell)",
                  "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
                  "affected": [{
                    "package": {"ecosystem": "Maven", "name": "org.springframework:spring-web"},
                    "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "5.3.0"}, {"fixed": "5.3.18"}]}]
                  }]
                }
                """);
        vulnDetails.put("GHSA-legacy-0001", """
                {
                  "id": "GHSA-legacy-0001",
                  "aliases": ["CVE-2025-99999"],
                  "summary": "Legacy parser vulnerability",
                  "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}],
                  "affected": [{
                    "package": {"ecosystem": "Maven", "name": "com.example:legacy-lib"},
                    "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "1.0.0"}, {"fixed": "1.1.0"}]}]
                  }]
                }
                """);

        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);

        server.createContext("/v1/querybatch", exchange -> {
            JsonNode req = mapper.readTree(exchange.getRequestBody());
            StringBuilder resultsJson = new StringBuilder("{\"results\":[");
            JsonNode queries = req.path("queries");
            for (int i = 0; i < queries.size(); i++) {
                if (i > 0) resultsJson.append(',');
                String purl = queries.get(i).path("package").path("purl").asText("");
                if (purl.equals("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1")) {
                    resultsJson.append("{\"vulns\":[{\"id\":\"GHSA-jfh8-c2jp-5v3q\"}]}");
                } else if (purl.equals("pkg:maven/org.springframework/spring-web@5.3.17")) {
                    resultsJson.append("{\"vulns\":[{\"id\":\"GHSA-36p3-wjmg-h94x\"}]}");
                } else if (purl.equals("pkg:maven/com.example/legacy-lib@1.0.0")) {
                    resultsJson.append("{\"vulns\":[{\"id\":\"GHSA-legacy-0001\"}]}");
                } else {
                    resultsJson.append("{}");
                }
            }
            resultsJson.append("]}");
            sendResponse(exchange, 200, "application/json", resultsJson.toString().getBytes(StandardCharsets.UTF_8));
        });

        server.createContext("/v1/vulns/", exchange -> {
            String path = exchange.getRequestURI().getPath();
            String id = path.substring("/v1/vulns/".length());
            String payload = vulnDetails.get(id);
            if (payload == null) {
                sendResponse(exchange, 404, "application/json", "{}".getBytes(StandardCharsets.UTF_8));
            } else {
                sendResponse(exchange, 200, "application/json", payload.getBytes(StandardCharsets.UTF_8));
            }
        });

        server.createContext("/maven2/", exchange -> {
            String relative = exchange.getRequestURI().getPath().substring("/maven2/".length());
            Path file = mavenRepoRoot.resolve(relative).normalize();
            if (!file.startsWith(mavenRepoRoot) || !Files.isRegularFile(file)) {
                sendResponse(exchange, 404, "text/plain", new byte[0]);
                return;
            }
            byte[] content = Files.readAllBytes(file);
            if ("HEAD".equalsIgnoreCase(exchange.getRequestMethod())) {
                exchange.sendResponseHeaders(200, -1);
                exchange.close();
                return;
            }
            sendResponse(exchange, 200, "application/octet-stream", content);
        });

        server.start();
        return server;
    }

    private static void sendResponse(HttpExchange exchange, int status, String contentType, byte[] body) throws IOException {
        exchange.getResponseHeaders().add("Content-Type", contentType);
        exchange.sendResponseHeaders(status, body.length);
        try (OutputStream os = exchange.getResponseBody()) {
            os.write(body);
        }
    }

    private static void publishArtifact(
            Path repoRoot, String groupId, String artifactId, String version, String pomXml, byte[] jarBytes
    ) throws IOException {
        Path versionDir = repoRoot.resolve(groupId.replace('.', '/')).resolve(artifactId).resolve(version);
        Files.createDirectories(versionDir);
        Files.writeString(versionDir.resolve(artifactId + "-" + version + ".pom"), pomXml);
        Files.write(versionDir.resolve(artifactId + "-" + version + ".jar"), jarBytes);
    }

    private static void publishMetadata(Path repoRoot, String groupId, String artifactId, List<String> versions)
            throws IOException {
        Path artifactDir = repoRoot.resolve(groupId.replace('.', '/')).resolve(artifactId);
        Files.createDirectories(artifactDir);
        StringBuilder sb = new StringBuilder();
        sb.append("<metadata><groupId>").append(groupId).append("</groupId>")
                .append("<artifactId>").append(artifactId).append("</artifactId>")
                .append("<versioning><versions>");
        for (String v : versions) {
            sb.append("<version>").append(v).append("</version>");
        }
        sb.append("</versions></versioning></metadata>");
        Files.writeString(artifactDir.resolve("maven-metadata.xml"), sb.toString());
    }

    private static String simplePom(String groupId, String artifactId, String version, String dependenciesBlock) {
        return """
                <project xmlns="http://maven.apache.org/POM/4.0.0">
                  <modelVersion>4.0.0</modelVersion>
                  <groupId>%s</groupId>
                  <artifactId>%s</artifactId>
                  <version>%s</version>
                  %s
                </project>
                """.formatted(groupId, artifactId, version, dependenciesBlock);
    }

    private static byte[] compileClassToJarBytes(Path workDir, String fqcn, String source) throws IOException {
        int lastDot = fqcn.lastIndexOf('.');
        String pkgPath = fqcn.substring(0, lastDot).replace('.', '/');
        String simpleName = fqcn.substring(lastDot + 1);

        Path srcFile = workDir.resolve("src").resolve(pkgPath).resolve(simpleName + ".java");
        Path classesDir = workDir.resolve("classes");
        Files.createDirectories(srcFile.getParent());
        Files.createDirectories(classesDir);
        Files.writeString(srcFile, source);

        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        assertNotNull(compiler);
        int exit = compiler.run(null, null, null, "-d", classesDir.toString(), srcFile.toString());
        assertEquals(0, exit, "Failed to compile test class " + fqcn);

        Path jarFile = workDir.resolve(simpleName + ".jar");
        String classEntry = pkgPath + "/" + simpleName + ".class";
        try (JarOutputStream jos = new JarOutputStream(Files.newOutputStream(jarFile))) {
            jos.putNextEntry(new JarEntry(classEntry));
            jos.write(Files.readAllBytes(classesDir.resolve(classEntry)));
            jos.closeEntry();
        }
        return Files.readAllBytes(jarFile);
    }
}
