package io.sca.core.resolver;

import io.sca.core.ScaAnalyzer;
import io.sca.core.ScaConfig;
import io.sca.core.compat.BinaryCompatibilityChecker;
import io.sca.core.model.CompatibilityResult;
import io.sca.core.model.ComponentCoordinate;
import io.sca.core.model.DependencyType;
import io.sca.core.model.Severity;
import io.sca.core.model.UpgradeRecommendation;
import io.sca.core.model.UpgradeStrategy;
import io.sca.core.model.VulnerabilityFinding;
import io.sca.core.vuln.OsvVulnerability;
import org.junit.jupiter.api.Test;

import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class UpgradeAdvisorTest {

    @Test
    void versionUtilsComputesMinimumSafeVersionAcrossBranchesAndFiltersPreReleases() {
        Optional<String> minSafe = VersionUtils.computeMinimumSafeVersion(
                "2.14.1",
                List.of(
                        List.of("2.12.4", "2.17.1"),
                        List.of("2.12.2", "2.16.0"),
                        List.of("2.12.3", "2.17.0")
                )
        );
        assertEquals(Optional.of("2.17.1"), minSafe);

        List<String> filtered = VersionUtils.filterUpgradeCandidates(
                "2.5.0",
                List.of("2.4.9", "2.5.0", "2.5.1-SNAPSHOT", "2.5.1", "2.5.2-RC1", "2.5.9", "2.6.0-M1", "2.6.2")
        );
        assertEquals(List.of("2.5.1", "2.5.9", "2.6.2"), filtered);
        assertTrue(VersionUtils.isMajorUpgrade("2.14.1", "3.0.0"));
        assertFalse(VersionUtils.isMajorUpgrade("2.14.1", "2.17.1"));
    }

    @Test
    void recommendsClosestParentUpgradeViaSimulation() {
        ScaConfig config = ScaAnalyzer.builder()
                .simulationEnabled(true)
                .compatibilityCheckEnabled(true)
                .maxCandidateVersionsToSimulate(10)
                .build()
                .config();

        ComponentCoordinate parent = ComponentCoordinate.of("org.springframework.boot", "spring-boot-starter-log4j2", "2.5.0");
        ComponentCoordinate log4j = ComponentCoordinate.of("org.apache.logging.log4j", "log4j-core", "2.14.1");

        ArtifactResolver fakeResolver = new ArtifactResolver() {
            @Override
            public List<String> listAvailableVersions(String groupId, String artifactId, String currentVersion) {
                return List.of("2.5.1", "2.5.5", "2.5.7", "2.5.8", "2.5.9", "2.5.15", "2.6.2");
            }

            @Override
            public Map<String, String> resolveTransitiveDependencies(ComponentCoordinate rootArtifact) {
                // 2.5.8 -> log4j 2.17.0 (still vulnerable to 2.17.1 fix), 2.5.9+ -> log4j 2.17.1 (safe!)
                String resolvedLog4j = VersionUtils.isGreaterThanOrEqual(rootArtifact.version(), "2.5.9")
                        ? "2.17.1"
                        : "2.17.0";
                return Map.of(
                        rootArtifact.groupArtifact(), rootArtifact.version(),
                        "org.apache.logging.log4j:log4j-core", resolvedLog4j
                );
            }

            @Override
            public Optional<Path> resolveJar(ComponentCoordinate artifact) {
                return Optional.of(Path.of("/tmp/" + artifact.artifactId() + "-" + artifact.version() + ".jar"));
            }
        };

        BinaryCompatibilityChecker alwaysCompatible = (oldJar, oldV, newJar, newV) ->
                CompatibilityResult.compatible("Compatible");

        UpgradeAdvisor advisor = new UpgradeAdvisor(config, fakeResolver, alwaysCompatible);
        VulnerabilityFinding finding1 = new VulnerabilityFinding(
                "GHSA-1", List.of("CVE-2021-44228"), Severity.CRITICAL, 10.0, "Log4Shell",
                log4j, DependencyType.TRANSITIVE, List.of(parent), List.of("2.12.4", "2.17.0"), List.of()
        );
        VulnerabilityFinding finding2 = new VulnerabilityFinding(
                "GHSA-2", List.of("CVE-2021-44832"), Severity.MEDIUM, 6.6, "JDBC Appender RCE",
                log4j, DependencyType.TRANSITIVE, List.of(parent), List.of("2.12.4", "2.17.1"), List.of()
        );

        List<UpgradeRecommendation> recs = advisor.recommend(List.of(finding1, finding2));
        assertEquals(1, recs.size());
        UpgradeRecommendation rec = recs.get(0);
        assertEquals(UpgradeStrategy.UPGRADE_PARENT, rec.strategy());
        assertEquals("org.springframework.boot:spring-boot-starter-log4j2", rec.targetGroupArtifact());
        assertEquals("2.5.0", rec.currentVersion());
        assertEquals("2.5.9", rec.recommendedVersion());
        assertTrue(rec.binaryCompatible());
        assertEquals(List.of("CVE-2021-44228", "CVE-2021-44832"), rec.resolvedVulnerabilityIds());
    }

    @Test
    void doesNotJumpParentAcrossMajorVersionAndFallsBackToSameMajorDirectOverride() {
        ScaConfig config = ScaAnalyzer.builder()
                .simulationEnabled(true)
                .compatibilityCheckEnabled(true)
                .build()
                .config();

        ComponentCoordinate parent = ComponentCoordinate.of("org.springframework.boot", "spring-boot-starter-tomcat", "3.4.4");
        ComponentCoordinate tomcat = ComponentCoordinate.of("org.apache.tomcat.embed", "tomcat-embed-core", "10.1.39");

        ArtifactResolver fakeResolver = new ArtifactResolver() {
            @Override
            public List<String> listAvailableVersions(String groupId, String artifactId, String currentVersion) {
                if ("spring-boot-starter-tomcat".equals(artifactId)) {
                    return List.of("3.4.5", "3.5.0", "4.0.0");
                }
                return List.of("10.1.40", "10.1.58", "11.0.14", "11.0.18");
            }

            @Override
            public Map<String, String> resolveTransitiveDependencies(ComponentCoordinate rootArtifact) {
                return switch (rootArtifact.version()) {
                    case "3.4.5" -> Map.of("org.apache.tomcat.embed:tomcat-embed-core", "10.1.40");
                    case "3.5.0" -> Map.of("org.apache.tomcat.embed:tomcat-embed-core", "10.1.44");
                    case "4.0.0" -> Map.of("org.apache.tomcat.embed:tomcat-embed-core", "11.0.14");
                    default -> Map.of();
                };
            }

            @Override
            public Optional<Path> resolveJar(ComponentCoordinate artifact) {
                return Optional.of(Path.of("/tmp/" + artifact.artifactId() + "-" + artifact.version() + ".jar"));
            }
        };

        BinaryCompatibilityChecker alwaysCompatible = (oldJar, oldV, newJar, newV) ->
                CompatibilityResult.compatible("No breaking changes");

        // OSV still reports CVEs on tomcat 11.0.14, while 10.1.58 is clean
        OsvVulnerability tomcat11Vuln = new OsvVulnerability(
                "GHSA-tomcat-11", List.of("CVE-2026-1111"), Severity.HIGH, 7.5,
                "Tomcat 11.0.14 still vulnerable", List.of("11.0.18"), List.of()
        );
        UpgradeAdvisor advisor = new UpgradeAdvisor(config, fakeResolver, alwaysCompatible, candidates -> {
            Map<ComponentCoordinate, List<OsvVulnerability>> map = new LinkedHashMap<>();
            for (ComponentCoordinate c : candidates) {
                map.put(c, "11.0.14".equals(c.version()) ? List.of(tomcat11Vuln) : List.of());
            }
            return map;
        });

        VulnerabilityFinding finding = new VulnerabilityFinding(
                "GHSA-tomcat-10", List.of("CVE-2026-1058"), Severity.HIGH, 8.2, "Tomcat vulnerability",
                tomcat, DependencyType.TRANSITIVE, List.of(parent), List.of("10.1.58", "11.0.18"), List.of()
        );

        List<UpgradeRecommendation> recs = advisor.recommend(List.of(finding));
        assertEquals(1, recs.size());
        UpgradeRecommendation rec = recs.get(0);
        // Must NOT jump spring-boot-starter-tomcat 3.4.4 -> 4.0.0!
        assertEquals(UpgradeStrategy.OVERRIDE_SAFE, rec.strategy());
        assertEquals("org.apache.tomcat.embed:tomcat-embed-core", rec.targetGroupArtifact());
        assertEquals("10.1.39", rec.currentVersion());
        assertEquals("10.1.58", rec.recommendedVersion());
        assertTrue(rec.binaryCompatible());
    }

    @Test
    void skipsStillVulnerableParentAndDirectCandidatesViaOsvReverification() {
        ScaConfig config = ScaAnalyzer.builder()
                .simulationEnabled(true)
                .compatibilityCheckEnabled(true)
                .build()
                .config();

        ComponentCoordinate parent = ComponentCoordinate.of("com.example", "starter", "3.4.0");
        ComponentCoordinate transitive = ComponentCoordinate.of("com.example", "child-lib", "10.1.1");
        ComponentCoordinate direct = ComponentCoordinate.of("com.example", "direct-lib", "2.0.0");

        ArtifactResolver fakeResolver = new ArtifactResolver() {
            @Override
            public List<String> listAvailableVersions(String groupId, String artifactId, String currentVersion) {
                if ("starter".equals(artifactId)) {
                    return List.of("3.4.1", "3.4.2");
                }
                if ("direct-lib".equals(artifactId)) {
                    return List.of("2.0.1", "2.0.2");
                }
                return List.of();
            }

            @Override
            public Map<String, String> resolveTransitiveDependencies(ComponentCoordinate rootArtifact) {
                return switch (rootArtifact.version()) {
                    case "3.4.1" -> Map.of("com.example:child-lib", "10.1.2");
                    case "3.4.2" -> Map.of("com.example:child-lib", "10.1.3");
                    default -> Map.of();
                };
            }

            @Override
            public Optional<Path> resolveJar(ComponentCoordinate artifact) {
                return Optional.of(Path.of("/tmp/" + artifact.artifactId() + "-" + artifact.version() + ".jar"));
            }
        };

        OsvVulnerability lingeringVuln = new OsvVulnerability(
                "GHSA-lingering", List.of("CVE-2026-2222"), Severity.HIGH, 7.5,
                "Another CVE still affects this version", List.of(), List.of()
        );

        // Both child-lib:10.1.2 and direct-lib:2.0.1 still have a lingering CVE in OSV!
        UpgradeAdvisor advisor = new UpgradeAdvisor(
                config,
                fakeResolver,
                (oldJar, oldV, newJar, newV) -> CompatibilityResult.compatible("Compatible"),
                candidates -> {
                    Map<ComponentCoordinate, List<OsvVulnerability>> map = new LinkedHashMap<>();
                    for (ComponentCoordinate c : candidates) {
                        boolean stillVulnerable =
                                ("child-lib".equals(c.artifactId()) && "10.1.2".equals(c.version()))
                                        || ("direct-lib".equals(c.artifactId()) && "2.0.1".equals(c.version()));
                        map.put(c, stillVulnerable ? List.of(lingeringVuln) : List.of());
                    }
                    return map;
                }
        );

        List<UpgradeRecommendation> recs = advisor.recommend(List.of(
                new VulnerabilityFinding(
                        "GHSA-child", List.of("CVE-2026-0001"), Severity.HIGH, 8.0, "Child CVE",
                        transitive, DependencyType.TRANSITIVE, List.of(parent), List.of("10.1.2"), List.of()
                ),
                new VulnerabilityFinding(
                        "GHSA-direct", List.of("CVE-2026-0002"), Severity.HIGH, 8.0, "Direct CVE",
                        direct, DependencyType.DIRECT, List.of(), List.of("2.0.1"), List.of()
                )
        ));

        assertEquals(2, recs.size());
        // Skipped starter:3.4.1 (child-lib:10.1.2 still vulnerable) and selected starter:3.4.2 (child-lib:10.1.3 clean)
        assertEquals(UpgradeStrategy.UPGRADE_PARENT, recs.get(0).strategy());
        assertEquals("3.4.2", recs.get(0).recommendedVersion());

        // Skipped direct-lib:2.0.1 (still vulnerable) and selected direct-lib:2.0.2 (clean)
        assertEquals(UpgradeStrategy.OVERRIDE_SAFE, recs.get(1).strategy());
        assertEquals("2.0.2", recs.get(1).recommendedVersion());
    }

    @Test
    void fallsBackToOverrideSafeAndBreakingWarningBasedOnCompatibilityCheck() {
        ScaConfig config = ScaAnalyzer.builder()
                .simulationEnabled(true)
                .compatibilityCheckEnabled(true)
                .build()
                .config();

        ComponentCoordinate safeLib = ComponentCoordinate.of("org.springframework", "spring-web", "5.3.17");
        ComponentCoordinate breakingLib = ComponentCoordinate.of("com.example", "legacy-lib", "1.5.0");
        ComponentCoordinate unfixedLib = ComponentCoordinate.of("com.example", "abandoned-lib", "0.9.0");

        ArtifactResolver fakeResolver = new ArtifactResolver() {
            @Override
            public List<String> listAvailableVersions(String groupId, String artifactId, String currentVersion) {
                return List.of();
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

        BinaryCompatibilityChecker checker = (oldJar, oldV, newJar, newV) -> {
            if ("5.3.18".equals(newV)) {
                return CompatibilityResult.compatible("No breaking changes");
            }
            return CompatibilityResult.incompatible(
                    false, false,
                    List.of("METHOD_REMOVED: com.example.Legacy#oldMethod()"),
                    "1 breaking change detected"
            );
        };

        UpgradeAdvisor advisor = new UpgradeAdvisor(config, fakeResolver, checker);
        List<UpgradeRecommendation> recs = advisor.recommend(List.of(
                new VulnerabilityFinding(
                        "GHSA-spring", List.of("CVE-2022-22965"), Severity.CRITICAL, 9.8, "Spring4Shell",
                        safeLib, DependencyType.DIRECT, List.of(), List.of("5.3.18"), List.of()
                ),
                new VulnerabilityFinding(
                        "GHSA-legacy", List.of("CVE-2023-0001"), Severity.HIGH, 8.1, "Legacy vuln",
                        breakingLib, DependencyType.DIRECT, List.of(), List.of("2.0.0"), List.of()
                ),
                new VulnerabilityFinding(
                        "GHSA-unfixed", List.of(), Severity.MEDIUM, 5.0, "No fix",
                        unfixedLib, DependencyType.DIRECT, List.of(), List.of(), List.of()
                )
        ));

        assertEquals(3, recs.size());

        UpgradeRecommendation springRec = recs.get(0);
        assertEquals(UpgradeStrategy.OVERRIDE_SAFE, springRec.strategy());
        assertEquals("5.3.18", springRec.recommendedVersion());
        assertTrue(springRec.binaryCompatible());

        UpgradeRecommendation legacyRec = recs.get(1);
        assertEquals(UpgradeStrategy.OVERRIDE_BREAKING_WARNING, legacyRec.strategy());
        assertEquals("2.0.0", legacyRec.recommendedVersion());
        assertFalse(legacyRec.binaryCompatible());
        assertFalse(legacyRec.compatibilityResult().breakingChanges().isEmpty());

        UpgradeRecommendation unfixedRec = recs.get(2);
        assertEquals(UpgradeStrategy.NO_FIX_AVAILABLE, unfixedRec.strategy());
        assertNull(unfixedRec.recommendedVersion());
    }
}
