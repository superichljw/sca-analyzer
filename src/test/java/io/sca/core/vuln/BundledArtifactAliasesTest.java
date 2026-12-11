package io.sca.core.vuln;

import io.sca.core.RepositoryConfig;
import io.sca.core.ScaConfig;
import io.sca.core.model.ComponentCoordinate;
import io.sca.core.model.Severity;
import io.sca.core.model.VulnerabilityFinding;
import io.sca.core.sbom.DependencyGraph;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class BundledArtifactAliasesTest {

    @Test
    void expandsKnownBundledArtifactsAtSameVersion() {
        ComponentCoordinate tomcatCore = ComponentCoordinate.of("org.apache.tomcat.embed", "tomcat-embed-core", "10.1.18");
        List<ComponentCoordinate> tomcatAliases = BundledArtifactAliases.aliasesOf(tomcatCore);
        assertTrue(BundledArtifactAliases.hasAliases(tomcatCore));
        assertTrue(tomcatAliases.contains(ComponentCoordinate.of("org.apache.tomcat", "tomcat-util", "10.1.18")));
        assertTrue(tomcatAliases.contains(ComponentCoordinate.of("org.apache.tomcat", "tomcat-catalina", "10.1.18")));
        assertTrue(tomcatAliases.contains(ComponentCoordinate.of("org.apache.tomcat", "tomcat-coyote", "10.1.18")));

        ComponentCoordinate nettyAll = ComponentCoordinate.of("io.netty", "netty-all", "4.1.94.Final");
        List<ComponentCoordinate> nettyAliases = BundledArtifactAliases.aliasesOf(nettyAll);
        assertTrue(nettyAliases.contains(ComponentCoordinate.of("io.netty", "netty-codec-http", "4.1.94.Final")));
        assertTrue(nettyAliases.contains(ComponentCoordinate.of("io.netty", "netty-codec-http2", "4.1.94.Final")));

        ComponentCoordinate regular = ComponentCoordinate.of("org.slf4j", "slf4j-api", "2.0.16");
        assertFalse(BundledArtifactAliases.hasAliases(regular));
        assertTrue(BundledArtifactAliases.aliasesOf(regular).isEmpty());
    }

    @Test
    void scannerMergesBundledAliasVulnerabilitiesDeduplicatesByCveAndAvoidsFalsePositives(@TempDir Path tempDir) {
        ComponentCoordinate tomcatCore = ComponentCoordinate.of("org.apache.tomcat.embed", "tomcat-embed-core", "10.1.18");
        ComponentCoordinate tomcatEl = ComponentCoordinate.of("org.apache.tomcat.embed", "tomcat-embed-el", "10.1.18");

        OsvVulnerability coreDirectVuln = new OsvVulnerability(
                "GHSA-direct-0001",
                List.of("CVE-2025-55668"),
                Severity.HIGH,
                7.5,
                "Tomcat session fixation",
                List.of("10.1.42"),
                List.of()
        );
        // Same CVE reported under a different advisory ID on tomcat-catalina -> must be deduplicated
        OsvVulnerability catalinaDuplicateVuln = new OsvVulnerability(
                "BIT-tomcat-2025-55668",
                List.of("CVE-2025-55668"),
                Severity.HIGH,
                7.5,
                "Duplicate via tomcat-catalina",
                List.of("10.1.42"),
                List.of()
        );
        // Registered ONLY against org.apache.tomcat:tomcat-util (omitted on tomcat-embed-core)
        OsvVulnerability utilOnlyVuln = new OsvVulnerability(
                "GHSA-4x29-79gh-6v8q",
                List.of("CVE-2026-53434"),
                Severity.CRITICAL,
                9.1,
                "Apache Tomcat util accepted misconfigured CRLs",
                List.of("10.1.56"),
                List.of("https://nvd.nist.gov/vuln/detail/CVE-2026-53434")
        );

        AtomicInteger providerCalls = new AtomicInteger();
        List<ComponentCoordinate> queriedTargets = new ArrayList<>();

        VulnerabilityProvider stubProvider = components -> {
            providerCalls.incrementAndGet();
            queriedTargets.addAll(components);
            Map<ComponentCoordinate, List<OsvVulnerability>> result = new LinkedHashMap<>();
            for (ComponentCoordinate c : components) {
                if (c.equals(tomcatCore)) {
                    result.put(c, List.of(coreDirectVuln));
                } else if (c.groupArtifact().equals("org.apache.tomcat:tomcat-catalina")) {
                    result.put(c, List.of(catalinaDuplicateVuln));
                } else if (c.groupArtifact().equals("org.apache.tomcat:tomcat-util")) {
                    result.put(c, List.of(utilOnlyVuln));
                } else {
                    result.put(c, List.of());
                }
            }
            return result;
        };

        ScaConfig config = new ScaConfig(
                List.of(RepositoryConfig.mavenCentral()),
                false,
                false,
                Set.of(),
                true,
                tempDir.resolve("cache"),
                Duration.ofHours(12),
                tempDir.resolve("m2"),
                ScaConfig.DEFAULT_OSV_BATCH_URL,
                Duration.ofSeconds(10),
                10,
                null
        );

        FileVulnerabilityCache cache = new FileVulnerabilityCache(config.cacheDirectory(), config.cacheTtl());
        // Pre-populate ONLY tomcat-embed-core in cache (simulating existing cache from before alias expansion)
        cache.put(tomcatCore.purl(), List.of(coreDirectVuln));

        VulnerabilityScanner scanner = new VulnerabilityScanner(config, stubProvider, cache);
        DependencyGraph graph = DependencyGraph.builder()
                .rootRef("app")
                .registerComponent(tomcatCore.purl(), tomcatCore)
                .registerComponent(tomcatEl.purl(), tomcatEl)
                .addEdge("app", tomcatCore.purl())
                .addEdge("app", tomcatEl.purl())
                .build();

        // First scan: tomcat-embed-core hits cache, aliases miss cache -> fetches tomcat-util & merges CVE-2026-53434
        VulnerabilityScanner.ScanResult first = scanner.scan(List.of(tomcatCore, tomcatEl), graph);
        assertEquals(2, first.scannedComponents());
        assertEquals(2, first.findings().size());

        List<String> findingIds = first.findings().stream().map(VulnerabilityFinding::displayId).toList();
        assertEquals(List.of("CVE-2026-53434", "CVE-2025-55668"), findingIds);
        // All findings attributed to tomcat-embed-core; tomcat-embed-el has zero false positives
        assertTrue(first.findings().stream().allMatch(f -> f.affectedComponent().equals(tomcatCore)));
        assertEquals(1, providerCalls.get());
        assertFalse(queriedTargets.contains(tomcatCore)); // already cached
        assertTrue(queriedTargets.contains(ComponentCoordinate.of("org.apache.tomcat", "tomcat-util", "10.1.18")));

        // Second scan: both primary and all bundled aliases are cached -> zero additional provider calls
        VulnerabilityScanner.ScanResult second = scanner.scan(List.of(tomcatCore, tomcatEl), graph);
        assertEquals(2, second.findings().size());
        assertEquals(1, providerCalls.get());
    }
}
