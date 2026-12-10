package io.sca.core.compat;

import io.sca.core.ScaAnalyzer;
import io.sca.core.ScaConfig;
import io.sca.core.model.CompatibilityResult;
import io.sca.core.model.ComponentCoordinate;
import io.sca.core.model.DependencyType;
import io.sca.core.model.ScaReport;
import io.sca.core.model.Severity;
import io.sca.core.model.SourceUsage;
import io.sca.core.model.UpgradeRecommendation;
import io.sca.core.model.UpgradeStrategy;
import io.sca.core.model.VulnerabilityFinding;
import io.sca.core.report.HtmlReportGenerator;
import io.sca.core.report.MarkdownReportGenerator;
import io.sca.core.resolver.ArtifactResolver;
import io.sca.core.resolver.UpgradeAdvisor;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.jar.JarEntry;
import java.util.jar.JarOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SourceUsageScannerTest {

    @Test
    void preservesAllBreakingChangesWithoutAutoDroppingInternalShadedEntries(@TempDir Path projectDir)
            throws IOException {
        Path javaFile = projectDir.resolve("src/main/java/com/fcpa/SampleController.java");
        Files.createDirectories(javaFile.getParent());
        Files.writeString(javaFile, """
                package com.fcpa;

                public class SampleController {
                    public String hello() { return "hi"; }
                }
                """);

        ScaConfig config = ScaAnalyzer.builder()
                .simulationEnabled(false)
                .compatibilityCheckEnabled(true)
                .projectSourceRoot(projectDir)
                .build()
                .config();

        ComponentCoordinate jackson = ComponentCoordinate.of("com.fasterxml.jackson.core", "jackson-core", "2.18.3");
        BinaryCompatibilityChecker rawJacksonBreaking = (oldJar, oldV, newJar, newV) ->
                CompatibilityResult.incompatible(
                        false,
                        false,
                        List.of(
                                "CLASS_REMOVED: com.fasterxml.jackson.core.internal.shaded.fdp.v2_18_3.JavaBigDecimalParser",
                                "METHOD_REMOVED: com.fasterxml.jackson.core.internal.shaded.fdp.v2_18_3.JavaBigDecimalParser#parseBigDecimal()"
                        ),
                        "Detected 2 breaking change(s)"
                );

        UpgradeAdvisor advisor = new UpgradeAdvisor(config, stubResolver(), rawJacksonBreaking);
        VulnerabilityFinding finding = new VulnerabilityFinding(
                "GHSA-jackson", List.of("CVE-2026-9999"), Severity.HIGH, 7.5, "Jackson DoS",
                jackson, DependencyType.TRANSITIVE, List.of(), List.of("2.18.11"), List.of()
        );

        List<UpgradeRecommendation> recs = advisor.recommend(List.of(finding));
        assertEquals(1, recs.size());
        UpgradeRecommendation rec = recs.get(0);
        // Must NOT drop breaking changes — keep them intact and show empty source usage separately
        assertEquals(UpgradeStrategy.OVERRIDE_BREAKING_WARNING, rec.strategy());
        assertFalse(rec.binaryCompatible());
        assertEquals(2, rec.compatibilityResult().breakingChanges().size());
        assertTrue(rec.compatibilityResult().affectedSourceUsages().isEmpty());
    }

    @Test
    void detectsLibraryClassUsagesFromJarAndBreakingApiUsagesInDedicatedReportColumns(@TempDir Path projectDir)
            throws IOException {
        // 1. Build a minimal synthetic JAR containing JsonFactory and an internal shaded parser
        Path sampleJar = projectDir.resolve("jackson-core-2.18.3.jar");
        try (JarOutputStream jos = new JarOutputStream(Files.newOutputStream(sampleJar))) {
            jos.putNextEntry(new JarEntry("com/fasterxml/jackson/core/JsonFactory.class"));
            jos.write(new byte[]{(byte) 0xCA, (byte) 0xFE, (byte) 0xBA, (byte) 0xBE});
            jos.closeEntry();

            jos.putNextEntry(new JarEntry("com/fasterxml/jackson/core/internal/shaded/fdp/v2_18_3/JavaBigDecimalParser.class"));
            jos.write(new byte[]{(byte) 0xCA, (byte) 0xFE, (byte) 0xBA, (byte) 0xBE});
            jos.closeEntry();
        }

        // 2. Write two project source files: one using normal JsonFactory, one calling a breaking internal class
        Path testJava = projectDir.resolve("src/main/java/com/fcpa/Test.java");
        Files.createDirectories(testJava.getParent());
        Files.writeString(testJava, """
                package com.fcpa;

                import com.fasterxml.jackson.core.JsonFactory;

                public class Test {
                    private final JsonFactory factory = new JsonFactory();
                }
                """);

        Path breakingJava = projectDir.resolve("src/main/java/com/fcpa/BreakingCaller.java");
        Files.writeString(breakingJava, """
                package com.fcpa;

                import com.fasterxml.jackson.core.internal.shaded.fdp.v2_18_3.JavaBigDecimalParser;

                public class BreakingCaller {
                    public Object parse(String s) {
                        return JavaBigDecimalParser.parseBigDecimal(s);
                    }
                }
                """);

        SourceUsageScanner scanner = new SourceUsageScanner(projectDir);

        // Option A: JAR-level usage scanning finds both Test.java (JsonFactory) and BreakingCaller.java
        List<SourceUsage> libraryUsages = scanner.findLibraryUsages(sampleJar);
        assertTrue(libraryUsages.stream().anyMatch(u ->
                u.filePath().equals("src/main/java/com/fcpa/Test.java")
                        && u.lineNumber() == 6
                        && u.symbol().equals("JsonFactory")
                        && !u.breakingApi()));
        assertTrue(libraryUsages.stream().anyMatch(u ->
                u.filePath().equals("src/main/java/com/fcpa/BreakingCaller.java")
                        && u.symbol().equals("JavaBigDecimalParser")));

        // Breaking API enrichment keeps ALL breaking changes and flags BreakingCaller.java as breakingApi=true
        CompatibilityResult raw = CompatibilityResult.incompatible(
                false,
                false,
                List.of(
                        "CLASS_REMOVED: com.fasterxml.jackson.core.internal.shaded.fdp.v2_18_3.JavaBigDecimalParser",
                        "METHOD_REMOVED: com.fasterxml.jackson.core.internal.shaded.fdp.v2_18_3.JavaBigDecimalParser#parseBigDecimal()",
                        "CLASS_REMOVED: com.fasterxml.jackson.core.internal.shaded.fdp.v2_18_3.JavaDoubleParser"
                ),
                "Detected 3 breaking changes"
        );
        CompatibilityResult enriched = scanner.enrichCompatibilityResult(raw, "2.18.3", "2.18.11");
        assertEquals(3, enriched.breakingChanges().size());
        assertTrue(enriched.affectedSourceUsages().stream().anyMatch(u ->
                u.filePath().equals("src/main/java/com/fcpa/BreakingCaller.java")
                        && u.lineNumber() == 7
                        && u.breakingApi()));

        // Verify HTML and Markdown reports render the dedicated "Used in Source" column + overflow-safe CSS
        ComponentCoordinate jackson = ComponentCoordinate.of("com.fasterxml.jackson.core", "jackson-core", "2.18.3");
        VulnerabilityFinding finding = new VulnerabilityFinding(
                "GHSA-jackson", List.of("CVE-2026-9999"), Severity.HIGH, 7.5, "Jackson DoS",
                jackson, DependencyType.DIRECT, List.of(), List.of("2.18.11"), List.of(), libraryUsages
        );
        UpgradeRecommendation rec = new UpgradeRecommendation(
                UpgradeStrategy.OVERRIDE_BREAKING_WARNING,
                jackson, "2.18.3", "2.18.11", jackson,
                false, enriched, "Breaking risk: " + enriched.summary(), List.of("CVE-2026-9999")
        );
        ScaReport report = new ScaReport(
                Instant.now(), "FCPA", "1.0.0", 1, 1, 0, List.of(finding), List.of(rec)
        );

        String md = new MarkdownReportGenerator().generate(report);
        assertTrue(md.contains("| Used in Source |"));
        assertTrue(md.contains("src/main/java/com/fcpa/Test.java:6"));
        assertTrue(md.contains("**[BREAKING]** `src/main/java/com/fcpa/BreakingCaller.java:7`"));

        String html = new HtmlReportGenerator().generate(report);
        assertTrue(html.contains("<th>Used in Source</th>"));
        assertTrue(html.contains("src/main/java/com/fcpa/Test.java:6"));
        assertTrue(html.contains("tag-breaking"));
        assertTrue(html.contains("src/main/java/com/fcpa/BreakingCaller.java:7"));
        assertTrue(html.contains("table-layout: fixed"));
        assertTrue(html.contains("overflow-wrap: anywhere"));
        assertTrue(html.contains("class=\"table-wrap\""));
    }

    private static ArtifactResolver stubResolver() {
        return new ArtifactResolver() {
            @Override
            public List<String> listAvailableVersions(String groupId, String artifactId, String currentVersion) {
                return List.of("2.18.11");
            }

            @Override
            public Map<String, String> resolveTransitiveDependencies(ComponentCoordinate rootArtifact) {
                return Map.of();
            }

            @Override
            public Optional<Path> resolveJar(ComponentCoordinate artifact) {
                return Optional.of(Path.of("/tmp/" + artifact.artifactId() + "-" + artifact.version() + ".jar"));
            }
        };
    }
}
