package io.sca.core;

import io.sca.core.model.CompatibilityResult;
import io.sca.core.model.ComponentCoordinate;
import io.sca.core.model.DependencyType;
import io.sca.core.model.ScaReport;
import io.sca.core.model.Severity;
import io.sca.core.model.UpgradeRecommendation;
import io.sca.core.model.UpgradeStrategy;
import io.sca.core.model.VulnerabilityFinding;
import org.junit.jupiter.api.Test;

import java.nio.file.Path;
import java.time.Instant;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ScaModelAndConfigTest {

    @Test
    void builderSetsDefaultsAndAllowsCustomization() {
        ScaAnalyzer analyzer = ScaAnalyzer.builder()
                .addRepository("nexus", "https://nexus.internal/repository/maven-public")
                .excludeGroupIdPrefix("com.company.internal")
                .simulationEnabled(false)
                .compatibilityCheckEnabled(true)
                .build();

        ScaConfig config = analyzer.config();
        assertEquals(2, config.repositories().size());
        assertEquals(RepositoryConfig.MAVEN_CENTRAL_URL, config.repositories().get(0).url());
        assertEquals("https://nexus.internal/repository/maven-public/", config.repositories().get(1).url());
        assertFalse(config.simulationEnabled());
        assertTrue(config.compatibilityCheckEnabled());

        assertTrue(config.isExcludedGroupId("com.company.internal"));
        assertTrue(config.isExcludedGroupId("com.company.internal.auth"));
        assertFalse(config.isExcludedGroupId("com.company.internal2"));
        assertFalse(config.isExcludedGroupId("org.apache.logging.log4j"));
    }

    @Test
    void componentCoordinateParsesAndFormatsMavenPurl() {
        ComponentCoordinate coord = ComponentCoordinate.fromPurl(
                "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1?type=jar"
        );
        assertEquals("org.apache.logging.log4j", coord.groupId());
        assertEquals("log4j-core", coord.artifactId());
        assertEquals("2.14.1", coord.version());
        assertEquals("org.apache.logging.log4j:log4j-core", coord.groupArtifact());
        assertEquals("org.apache.logging.log4j:log4j-core:2.14.1", coord.gav());

        ComponentCoordinate upgraded = coord.withVersion("2.17.1");
        assertEquals("pkg:maven/org.apache.logging.log4j/log4j-core@2.17.1", upgraded.purl());
    }

    @Test
    void reportAndFindingHelpersSummarizeCorrectly() {
        ComponentCoordinate log4j = ComponentCoordinate.of("org.apache.logging.log4j", "log4j-core", "2.14.1");
        ComponentCoordinate parent = ComponentCoordinate.of("org.springframework.boot", "spring-boot-starter-log4j2", "2.5.0");

        VulnerabilityFinding finding = new VulnerabilityFinding(
                "GHSA-jfh8-c2jp-5v3q",
                List.of("CVE-2021-44228"),
                Severity.fromCvssScore(10.0),
                10.0,
                "Log4Shell RCE",
                log4j,
                DependencyType.TRANSITIVE,
                List.of(parent),
                List.of("2.17.1"),
                List.of("https://nvd.nist.gov/vuln/detail/CVE-2021-44228")
        );
        assertEquals("CVE-2021-44228", finding.displayId());
        assertEquals(Severity.CRITICAL, finding.severity());

        UpgradeRecommendation rec = new UpgradeRecommendation(
                UpgradeStrategy.UPGRADE_PARENT,
                parent,
                "2.5.0",
                "2.6.2",
                log4j,
                true,
                CompatibilityResult.compatible("Parent upgrade resolves safe transitive version"),
                "Upgrading spring-boot-starter-log4j2 to 2.6.2 brings log4j-core 2.17.0+",
                List.of("CVE-2021-44228")
        );

        ScaReport report = new ScaReport(
                Instant.now(),
                "sample-app",
                "1.0.0",
                10,
                9,
                1,
                List.of(finding),
                List.of(rec)
        );
        assertTrue(report.hasVulnerabilities());
        assertEquals(1, report.countBySeverity(Severity.CRITICAL));
        assertEquals(0, report.countBySeverity(Severity.HIGH));
        assertFalse(report.hasBreakingRecommendations());
    }

    @Test
    void analyzeValidatesNonExistentFile() {
        ScaAnalyzer analyzer = ScaAnalyzer.builder().build();
        assertThrows(ScaException.class, () -> analyzer.analyze(Path.of("/non-existent/bom.json")));
    }
}
