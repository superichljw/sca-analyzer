package io.sca.core.report;

import io.sca.core.model.CompatibilityResult;
import io.sca.core.model.ComponentCoordinate;
import io.sca.core.model.DependencyType;
import io.sca.core.model.ScaReport;
import io.sca.core.model.Severity;
import io.sca.core.model.SourceUsage;
import io.sca.core.model.UpgradeRecommendation;
import io.sca.core.model.UpgradeStrategy;
import io.sca.core.model.VulnerabilityFinding;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ReportWritersTest {

    @Test
    void writesJsonMarkdownHtmlAndSbomReports(@TempDir Path tempDir) throws IOException {
        ComponentCoordinate parent = ComponentCoordinate.of("org.springframework.boot", "spring-boot-starter-log4j2", "2.5.0");
        ComponentCoordinate log4j = ComponentCoordinate.of("org.apache.logging.log4j", "log4j-core", "2.14.1");

        VulnerabilityFinding finding = new VulnerabilityFinding(
                "GHSA-jfh8-c2jp-5v3q",
                List.of("CVE-2021-44228"),
                Severity.CRITICAL,
                10.0,
                "Log4j <script>alert(1)</script> RCE",
                log4j,
                DependencyType.TRANSITIVE,
                List.of(parent),
                List.of("2.17.1"),
                List.of("https://nvd.nist.gov/vuln/detail/CVE-2021-44228"),
                List.of(
                        SourceUsage.libraryUsage("src/main/java/App.java", 12, "org.apache.logging.log4j.core.Logger"),
                        SourceUsage.libraryUsage("src/main/java/Service.java", 25, "org.apache.logging.log4j.core.Logger")
                )
        );

        UpgradeRecommendation rec = new UpgradeRecommendation(
                UpgradeStrategy.OVERRIDE_BREAKING_WARNING,
                log4j,
                "2.14.1",
                "3.0.0",
                log4j,
                false,
                CompatibilityResult.incompatible(
                        false,
                        false,
                        List.of("METHOD_REMOVED: Foo#bar()"),
                        "1 breaking change",
                        List.of(SourceUsage.breakingUsage(
                                "src/main/java/App.java", 40, "Foo#bar()", "METHOD_REMOVED: Foo#bar()"))
                ),
                "Major version upgrade required",
                List.of("CVE-2021-44228")
        );

        String sampleSbomJson = """
                {
                  "bomFormat": "CycloneDX",
                  "specVersion": "1.5",
                  "version": 1,
                  "components": []
                }
                """;

        ScaReport report = new ScaReport(
                Instant.parse("2026-12-10T01:00:00Z"),
                "payment-service",
                "1.0.0",
                10,
                9,
                1,
                List.of(finding),
                List.of(rec),
                sampleSbomJson
        );

        Map<ReportFormat, Path> files = ReportWriters.writeAll(
                report,
                tempDir,
                List.of(ReportFormat.JSON, ReportFormat.MARKDOWN, ReportFormat.HTML, ReportFormat.SBOM)
        );

        assertEquals(4, files.size());

        String json = Files.readString(files.get(ReportFormat.JSON));
        assertTrue(json.contains("CVE-2021-44228"));
        assertTrue(json.contains("OVERRIDE_BREAKING_WARNING"));
        assertTrue(json.contains("payment-service"));
        // Verify sbomJson is NOT duplicated inside sca-report.json
        assertFalse(json.contains("sbomJson"));

        String md = Files.readString(files.get(ReportFormat.MARKDOWN));
        assertTrue(md.contains("# SCA Vulnerability & Safe Upgrade Report"));
        assertTrue(md.contains("CVE-2021-44228"));
        assertTrue(md.contains("METHOD_REMOVED: Foo#bar()"));

        String html = Files.readString(files.get(ReportFormat.HTML));
        assertTrue(html.contains("<!DOCTYPE html>"));
        assertTrue(html.contains("CVE-2021-44228"));
        assertTrue(html.contains("METHOD_REMOVED: Foo#bar()"));
        // Verify XSS escaping in HTML report
        assertFalse(html.contains("<script>alert(1)</script>"));
        assertTrue(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        // Verify interactive severity card filter attributes & script
        assertTrue(html.contains("data-filter=\"ALL\""));
        assertTrue(html.contains("data-filter=\"CRITICAL\""));
        assertTrue(html.contains("data-filter=\"HIGH\""));
        assertTrue(html.contains("data-filter=\"MEDIUM\""));
        assertTrue(html.contains("data-filter=\"LOW\""));
        assertTrue(html.contains("data-severities=\"CRITICAL\""));
        assertTrue(html.contains("data-severity=\"CRITICAL\""));
        assertTrue(html.contains("applyFilter('ALL')"));
        // Verify collapsible sections (collapsed by default) & section toggle buttons
        assertTrue(html.contains("<details class=\"report-section\" id=\"section-recommendations\">"));
        assertTrue(html.contains("<details class=\"report-section\" id=\"section-findings\">"));
        assertTrue(html.contains("data-section=\"RECOMMENDATIONS\""));
        assertTrue(html.contains("data-section=\"FINDINGS\""));
        assertTrue(html.contains("applySection('ALL')"));
        // Verify collapsible Used in Source boxes (both normal and breaking)
        assertTrue(html.contains("<details class=\"usage-box\"><summary>2 usages (2 files)</summary>"));
        assertTrue(html.contains("<details class=\"usage-box usage-box-breaking\"><summary><span class=\"tag-breaking\">BREAKING</span>3 usages (2 files, 1 breaking)</summary>"));

        Path sbomFile = files.get(ReportFormat.SBOM);
        assertEquals("sbom.json", sbomFile.getFileName().toString());
        assertEquals(sampleSbomJson, Files.readString(sbomFile));

        assertEquals(ReportFormat.SBOM, ReportFormat.fromString("sbom"));
        assertEquals(ReportFormat.SBOM, ReportFormat.fromString("bom"));
        assertEquals(ReportFormat.SBOM, ReportFormat.fromString("cyclonedx"));
    }
}
