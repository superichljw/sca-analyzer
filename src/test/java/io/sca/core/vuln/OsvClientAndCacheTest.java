package io.sca.core.vuln;

import com.sun.net.httpserver.HttpServer;
import io.sca.core.ScaAnalyzer;
import io.sca.core.model.DependencyType;
import io.sca.core.model.ScaReport;
import io.sca.core.model.Severity;
import io.sca.core.model.VulnerabilityFinding;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class OsvClientAndCacheTest {

    private HttpServer server;
    private final AtomicInteger batchCalls = new AtomicInteger();
    private final AtomicInteger detailCalls = new AtomicInteger();

    @BeforeEach
    void setUp() throws IOException {
        batchCalls.set(0);
        detailCalls.set(0);
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);

        server.createContext("/v1/querybatch", exchange -> {
            batchCalls.incrementAndGet();
            String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);

            // Expecting 2 scanned components (starter + log4j-core); internal-sdk excluded
            String responseJson;
            if (body.contains("log4j-core@2.14.1")) {
                responseJson = """
                        {
                          "results": [
                            {},
                            {
                              "vulns": [
                                { "id": "GHSA-jfh8-c2jp-5v3q", "modified": "2024-01-01T00:00:00Z" }
                              ]
                            }
                          ]
                        }
                        """;
            } else {
                responseJson = """
                        { "results": [ {} ] }
                        """;
            }

            byte[] bytes = responseJson.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, bytes.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(bytes);
            }
        });

        server.createContext("/v1/vulns/GHSA-jfh8-c2jp-5v3q", exchange -> {
            detailCalls.incrementAndGet();
            String detailJson = """
                    {
                      "id": "GHSA-jfh8-c2jp-5v3q",
                      "aliases": ["CVE-2021-44228"],
                      "summary": "Remote code injection in Log4j",
                      "severity": [
                        {
                          "type": "CVSS_V3",
                          "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"
                        }
                      ],
                      "affected": [
                        {
                          "package": {
                            "ecosystem": "Maven",
                            "name": "org.apache.logging.log4j:log4j-core"
                          },
                          "ranges": [
                            {
                              "type": "ECOSYSTEM",
                              "events": [
                                { "introduced": "2.0-beta9" },
                                { "fixed": "2.17.1" },
                                { "introduced": "2.12.0" },
                                { "fixed": "2.12.4" }
                              ]
                            }
                          ]
                        }
                      ],
                      "references": [
                        { "type": "ADVISORY", "url": "https://nvd.nist.gov/vuln/detail/CVE-2021-44228" }
                      ]
                    }
                    """;
            byte[] bytes = detailJson.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, bytes.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(bytes);
            }
        });

        server.start();
    }

    @AfterEach
    void tearDown() {
        if (server != null) {
            server.stop(0);
        }
    }

    @Test
    void analyzesSbomWithOsvBatchHydrationExclusionAndLocalCache(@TempDir Path tempDir) throws IOException {
        Path sbomFile = tempDir.resolve("bom.json");
        Files.writeString(sbomFile, """
                {
                  "bomFormat": "CycloneDX",
                  "specVersion": "1.5",
                  "metadata": {
                    "component": {
                      "type": "application",
                      "bom-ref": "pkg:maven/com.mycompany/demo-app@1.0.0",
                      "group": "com.mycompany",
                      "name": "demo-app",
                      "version": "1.0.0",
                      "purl": "pkg:maven/com.mycompany/demo-app@1.0.0"
                    }
                  },
                  "components": [
                    {
                      "type": "library",
                      "bom-ref": "pkg:maven/org.springframework.boot/spring-boot-starter-log4j2@2.5.0",
                      "group": "org.springframework.boot",
                      "name": "spring-boot-starter-log4j2",
                      "version": "2.5.0",
                      "purl": "pkg:maven/org.springframework.boot/spring-boot-starter-log4j2@2.5.0"
                    },
                    {
                      "type": "library",
                      "bom-ref": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
                      "group": "org.apache.logging.log4j",
                      "name": "log4j-core",
                      "version": "2.14.1",
                      "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"
                    },
                    {
                      "type": "library",
                      "bom-ref": "pkg:maven/com.mycompany.internal/internal-sdk@1.0.0",
                      "group": "com.mycompany.internal",
                      "name": "internal-sdk",
                      "version": "1.0.0",
                      "purl": "pkg:maven/com.mycompany.internal/internal-sdk@1.0.0"
                    }
                  ],
                  "dependencies": [
                    {
                      "ref": "pkg:maven/com.mycompany/demo-app@1.0.0",
                      "dependsOn": [
                        "pkg:maven/org.springframework.boot/spring-boot-starter-log4j2@2.5.0",
                        "pkg:maven/com.mycompany.internal/internal-sdk@1.0.0"
                      ]
                    },
                    {
                      "ref": "pkg:maven/org.springframework.boot/spring-boot-starter-log4j2@2.5.0",
                      "dependsOn": [
                        "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"
                      ]
                    }
                  ]
                }
                """);

        Path cacheDir = tempDir.resolve("cache");
        String osvUrl = "http://127.0.0.1:" + server.getAddress().getPort() + "/v1/querybatch";

        ScaAnalyzer analyzer = ScaAnalyzer.builder()
                .osvApiUrl(osvUrl)
                .cacheDirectory(cacheDir)
                .excludeGroupIdPrefix("com.mycompany.internal")
                .simulationEnabled(false)
                .compatibilityCheckEnabled(false)
                .build();

        // First run: cache miss -> calls OSV querybatch (initial scan + candidate re-verification) + detail endpoint
        ScaReport firstReport = analyzer.analyze(sbomFile);
        assertEquals(3, firstReport.totalComponents());
        assertEquals(2, firstReport.scannedComponents());
        assertEquals(1, firstReport.excludedComponents());
        assertEquals(1, firstReport.findings().size());

        VulnerabilityFinding finding = firstReport.findings().get(0);
        assertEquals("CVE-2021-44228", finding.displayId());
        assertEquals(Severity.CRITICAL, finding.severity());
        assertEquals(10.0, finding.cvssScore());
        assertEquals(DependencyType.TRANSITIVE, finding.dependencyType());
        assertEquals(1, finding.rootParents().size());
        assertEquals("org.springframework.boot:spring-boot-starter-log4j2:2.5.0", finding.rootParents().get(0).gav());
        assertEquals(List.of("2.12.4", "2.17.1"), finding.fixedVersions());

        assertEquals(2, batchCalls.get());
        assertEquals(1, detailCalls.get());

        // Second run: full cache hit (both SBOM components and candidate) -> zero additional HTTP calls
        ScaReport secondReport = analyzer.analyze(sbomFile);
        assertEquals(1, secondReport.findings().size());
        assertEquals(2, batchCalls.get());
        assertEquals(1, detailCalls.get());
    }

    @Test
    void fileCacheRespectsTtlExpiration(@TempDir Path tempDir) {
        Instant t0 = Instant.parse("2026-12-10T00:00:00Z");
        Clock fixedStart = Clock.fixed(t0, ZoneOffset.UTC);
        FileVulnerabilityCache writerCache = new FileVulnerabilityCache(tempDir, Duration.ofHours(1), fixedStart);

        String purl = "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1";
        writerCache.put(purl, List.of(new OsvVulnerability(
                "GHSA-test", List.of("CVE-2021-44228"), Severity.CRITICAL, 10.0,
                "Test", List.of("2.17.1"), List.of()
        )));

        // Within TTL -> hit
        FileVulnerabilityCache validReader = new FileVulnerabilityCache(
                tempDir, Duration.ofHours(1), Clock.fixed(t0.plus(Duration.ofMinutes(30)), ZoneOffset.UTC));
        assertTrue(validReader.get(purl).isPresent());
        assertEquals(1, validReader.get(purl).orElseThrow().size());

        // Past TTL -> miss
        FileVulnerabilityCache expiredReader = new FileVulnerabilityCache(
                tempDir, Duration.ofHours(1), Clock.fixed(t0.plus(Duration.ofHours(2)), ZoneOffset.UTC));
        assertTrue(expiredReader.get(purl).isEmpty());
    }
}
