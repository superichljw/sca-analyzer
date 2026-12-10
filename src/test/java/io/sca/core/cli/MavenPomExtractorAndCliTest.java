package io.sca.core.cli;

import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.io.PrintStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.jar.JarEntry;
import java.util.jar.JarOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class MavenPomExtractorAndCliTest {

    private HttpServer mockServer;

    @BeforeEach
    void setUp() throws IOException {
        byte[] emptyJar = buildMinimalJarBytes();
        mockServer = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);

        mockServer.createContext("/v1/querybatch", exchange -> {
            String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            String[] segments = body.split("\"purl\"");
            StringBuilder results = new StringBuilder("[");
            for (int i = 1; i < segments.length; i++) {
                if (i > 1) {
                    results.append(",");
                }
                if (segments[i].contains("vuln-lib@1.0.0")) {
                    results.append("""
                            {
                              "vulns": [
                                {
                                  "id": "GHSA-pom-cli-0001",
                                  "aliases": ["CVE-2026-9999"],
                                  "summary": "Critical transitive vulnerability in vuln-lib",
                                  "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"}],
                                  "affected": [{
                                    "package": {"ecosystem": "Maven", "name": "com.example.test:vuln-lib"},
                                    "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "1.0.0"}, {"fixed": "1.0.1"}]}]
                                  }]
                                }
                              ]
                            }
                            """);
                } else {
                    results.append("{}");
                }
            }
            results.append("]");
            byte[] resp = ("{\"results\":" + results + "}").getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, resp.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(resp);
            }
        });

        mockServer.createContext("/maven2/", exchange -> {
            String path = exchange.getRequestURI().getPath();
            byte[] body;
            if (path.endsWith("/demo-starter/maven-metadata.xml")) {
                body = """
                        <metadata>
                          <groupId>com.example.test</groupId>
                          <artifactId>demo-starter</artifactId>
                          <versioning>
                            <versions>
                              <version>1.0.0</version>
                              <version>1.1.0</version>
                            </versions>
                          </versioning>
                        </metadata>
                        """.getBytes(StandardCharsets.UTF_8);
            } else if (path.endsWith("/demo-starter-1.0.0.pom")) {
                body = """
                        <project xmlns="http://maven.apache.org/POM/4.0.0">
                          <modelVersion>4.0.0</modelVersion>
                          <groupId>com.example.test</groupId>
                          <artifactId>demo-starter</artifactId>
                          <version>1.0.0</version>
                          <dependencies>
                            <dependency>
                              <groupId>com.example.test</groupId>
                              <artifactId>vuln-lib</artifactId>
                              <version>1.0.0</version>
                            </dependency>
                          </dependencies>
                        </project>
                        """.getBytes(StandardCharsets.UTF_8);
            } else if (path.endsWith("/demo-starter-1.1.0.pom")) {
                body = """
                        <project xmlns="http://maven.apache.org/POM/4.0.0">
                          <modelVersion>4.0.0</modelVersion>
                          <groupId>com.example.test</groupId>
                          <artifactId>demo-starter</artifactId>
                          <version>1.1.0</version>
                          <dependencies>
                            <dependency>
                              <groupId>com.example.test</groupId>
                              <artifactId>vuln-lib</artifactId>
                              <version>1.0.1</version>
                            </dependency>
                          </dependencies>
                        </project>
                        """.getBytes(StandardCharsets.UTF_8);
            } else if (path.endsWith("/vuln-lib-1.0.0.pom")) {
                body = """
                        <project xmlns="http://maven.apache.org/POM/4.0.0">
                          <modelVersion>4.0.0</modelVersion>
                          <groupId>com.example.test</groupId>
                          <artifactId>vuln-lib</artifactId>
                          <version>1.0.0</version>
                        </project>
                        """.getBytes(StandardCharsets.UTF_8);
            } else if (path.endsWith("/vuln-lib-1.0.1.pom")) {
                body = """
                        <project xmlns="http://maven.apache.org/POM/4.0.0">
                          <modelVersion>4.0.0</modelVersion>
                          <groupId>com.example.test</groupId>
                          <artifactId>vuln-lib</artifactId>
                          <version>1.0.1</version>
                        </project>
                        """.getBytes(StandardCharsets.UTF_8);
            } else if (path.endsWith(".jar")) {
                body = emptyJar;
            } else {
                exchange.sendResponseHeaders(404, -1);
                exchange.close();
                return;
            }
            exchange.sendResponseHeaders(200, body.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(body);
            }
        });

        mockServer.start();
    }

    @AfterEach
    void tearDown() {
        if (mockServer != null) {
            mockServer.stop(0);
        }
    }

    @Test
    void cliAnalyzesPomDirectlySkipsSystemAndTestScopesAndRecommendsParentUpgrade(@TempDir Path tempDir)
            throws IOException {
        int port = mockServer.getAddress().getPort();
        String osvUrl = "http://127.0.0.1:" + port + "/v1/querybatch";
        String mavenRepoUrl = "http://127.0.0.1:" + port + "/maven2";

        Path pomFile = tempDir.resolve("pom.xml");
        Files.writeString(pomFile, """
                <project xmlns="http://maven.apache.org/POM/4.0.0">
                  <modelVersion>4.0.0</modelVersion>
                  <groupId>com.example</groupId>
                  <artifactId>fcpa-sample</artifactId>
                  <version>1.0.0</version>

                  <properties>
                    <starter.version>1.0.0</starter.version>
                  </properties>

                  <dependencyManagement>
                    <dependencies>
                      <dependency>
                        <groupId>com.example.test</groupId>
                        <artifactId>demo-starter</artifactId>
                        <version>${starter.version}</version>
                      </dependency>
                    </dependencies>
                  </dependencyManagement>

                  <dependencies>
                    <dependency>
                      <groupId>com.example.test</groupId>
                      <artifactId>demo-starter</artifactId>
                    </dependency>
                    <dependency>
                      <groupId>com.niceid</groupId>
                      <artifactId>niceid</artifactId>
                      <version>1.0</version>
                      <scope>system</scope>
                      <systemPath>${project.basedir}/libs/NiceID.jar</systemPath>
                    </dependency>
                    <dependency>
                      <groupId>org.junit.jupiter</groupId>
                      <artifactId>junit-jupiter</artifactId>
                      <version>5.12.2</version>
                      <scope>test</scope>
                    </dependency>
                  </dependencies>
                </project>
                """);

        Path outDir = tempDir.resolve("target/sca-reports");
        Path localRepo = tempDir.resolve("m2-repo");

        ByteArrayOutputStream outBuf = new ByteArrayOutputStream();
        ByteArrayOutputStream errBuf = new ByteArrayOutputStream();

        int exitCode = ScaCli.execute(new String[]{
                "--pom", pomFile.toString(),
                "--out", outDir.toString(),
                "--repo", mavenRepoUrl,
                "--osv-url", osvUrl,
                "--local-repo", localRepo.toString(),
                "--no-cache"
        }, new PrintStream(outBuf), new PrintStream(errBuf));

        assertEquals(0, exitCode, "CLI stderr: " + errBuf);
        assertTrue(Files.isRegularFile(outDir.resolve("sca-report.json")));
        assertTrue(Files.isRegularFile(outDir.resolve("sca-report.md")));
        assertTrue(Files.isRegularFile(outDir.resolve("sca-report.html")));

        String json = Files.readString(outDir.resolve("sca-report.json"));
        assertTrue(json.contains("CVE-2026-9999"), "Should detect transitive CVE");
        assertTrue(json.contains("UPGRADE_PARENT"), "Should recommend parent upgrade via Aether simulation");
        assertTrue(json.contains("1.1.0"), "Should recommend demo-starter 1.1.0");

        // Verify --fail-on HIGH returns non-zero exit code 1
        int failExit = ScaCli.execute(new String[]{
                "--pom", pomFile.toString(),
                "--out", outDir.toString(),
                "--repo", mavenRepoUrl,
                "--osv-url", osvUrl,
                "--local-repo", localRepo.toString(),
                "--no-cache",
                "--fail-on", "HIGH"
        }, new PrintStream(new ByteArrayOutputStream()), new PrintStream(errBuf));

        assertEquals(1, failExit);
    }

    private static byte[] buildMinimalJarBytes() throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (JarOutputStream jos = new JarOutputStream(baos)) {
            jos.putNextEntry(new JarEntry("META-INF/MANIFEST.MF"));
            jos.write("Manifest-Version: 1.0\n".getBytes(StandardCharsets.UTF_8));
            jos.closeEntry();
        }
        return baos.toByteArray();
    }
}
