package io.sca.core.report;

import io.sca.core.model.CompatibilityResult;
import io.sca.core.model.ComponentCoordinate;
import io.sca.core.model.DependencyType;
import io.sca.core.model.ScaReport;
import io.sca.core.model.Severity;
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
    void writesJsonMarkdownAndHtmlReports(@TempDir Path tempDir) throws IOException {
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
                List.of("https://nvd.nist.gov/vuln/detail/CVE-2021-44228")
        );

        UpgradeRecommendation rec = new UpgradeRecommendation(
                UpgradeStrategy.OVERRIDE_BREAKING_WARNING,
                log4j,
                "2.14.1",
                "3.0.0",
                log4j,
                false,
                CompatibilityResult.incompatible(false, false, List.of("METHOD_REMOVED: Foo#bar()"), "1 breaking change"),
                "Major version upgrade required",
                List.of("CVE-2021-44228")
        );

        ScaReport report = new ScaReport(
                Instant.parse("2026-12-10T01:00:00Z"),
                "payment-service",
                "1.0.0",
                10,
                9,
                1,
                List.of(finding),
                List.of(rec)
        );

        Map<ReportFormat, Path> files = ReportWriters.writeAll(
                report,
                tempDir,
                List.of(ReportFormat.JSON, ReportFormat.MARKDOWN, ReportFormat.HTML)
        );

        assertEquals(3, files.size());

        String json = Files.readString(files.get(ReportFormat.JSON));
        assertTrue(json.contains("CVE-2021-44228"));
        assertTrue(json.contains("OVERRIDE_BREAKING_WARNING"));
        assertTrue(json.contains("payment-service"));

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
    }
}
