package io.sca.core.sbom;

import io.sca.core.model.ComponentCoordinate;
import io.sca.core.model.DependencyType;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CycloneDxSbomParserTest {

    private static final String SAMPLE_BOM = """
            {
              "bomFormat": "CycloneDX",
              "specVersion": "1.5",
              "version": 1,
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
                  "bom-ref": "pkg:maven/org.apache.logging.log4j/log4j-slf4j-impl@2.14.1",
                  "group": "org.apache.logging.log4j",
                  "name": "log4j-slf4j-impl",
                  "version": "2.14.1",
                  "purl": "pkg:maven/org.apache.logging.log4j/log4j-slf4j-impl@2.14.1"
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
                  "bom-ref": "pkg:maven/com.mycompany.internal/internal-sdk@1.2.0",
                  "group": "com.mycompany.internal",
                  "name": "internal-sdk",
                  "version": "1.2.0",
                  "purl": "pkg:maven/com.mycompany.internal/internal-sdk@1.2.0"
                },
                {
                  "type": "library",
                  "bom-ref": "pkg:npm/lodash@4.17.21",
                  "name": "lodash",
                  "version": "4.17.21",
                  "purl": "pkg:npm/lodash@4.17.21"
                }
              ],
              "dependencies": [
                {
                  "ref": "pkg:maven/com.mycompany/demo-app@1.0.0",
                  "dependsOn": [
                    "pkg:maven/org.springframework.boot/spring-boot-starter-log4j2@2.5.0",
                    "pkg:maven/com.mycompany.internal/internal-sdk@1.2.0"
                  ]
                },
                {
                  "ref": "pkg:maven/org.springframework.boot/spring-boot-starter-log4j2@2.5.0",
                  "dependsOn": [
                    "pkg:maven/org.apache.logging.log4j/log4j-slf4j-impl@2.14.1"
                  ]
                },
                {
                  "ref": "pkg:maven/org.apache.logging.log4j/log4j-slf4j-impl@2.14.1",
                  "dependsOn": [
                    "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"
                  ]
                },
                {
                  "ref": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
                  "dependsOn": [
                    "pkg:maven/org.apache.logging.log4j/log4j-slf4j-impl@2.14.1"
                  ]
                }
              ]
            }
            """;

    @Test
    void parsesComponentsAndReverseTracesMultiHopTransitiveDependencyWithCycle() {
        CycloneDxSbomParser parser = new CycloneDxSbomParser();
        SbomParseResult result = parser.parse(new ByteArrayInputStream(SAMPLE_BOM.getBytes(StandardCharsets.UTF_8)));

        assertEquals("demo-app", result.projectName());
        assertEquals("1.0.0", result.projectVersion());
        // Non-Maven npm component should be skipped, leaving 4 Maven components
        assertEquals(4, result.components().size());

        DependencyGraph graph = result.dependencyGraph();
        ComponentCoordinate starter = ComponentCoordinate.of(
                "org.springframework.boot", "spring-boot-starter-log4j2", "2.5.0");
        ComponentCoordinate log4jCore = ComponentCoordinate.of(
                "org.apache.logging.log4j", "log4j-core", "2.14.1");
        ComponentCoordinate internalSdk = ComponentCoordinate.of(
                "com.mycompany.internal", "internal-sdk", "1.2.0");

        assertEquals(DependencyType.DIRECT, graph.classify(starter));
        assertEquals(DependencyType.DIRECT, graph.classify(internalSdk));
        assertEquals(DependencyType.TRANSITIVE, graph.classify(log4jCore));

        // Direct dependencies have no root parents above them
        assertTrue(graph.findRootParents(starter).isEmpty());

        // Transitive log4j-core (even with a cycle to log4j-slf4j-impl) traces back cleanly to starter
        List<ComponentCoordinate> rootParents = graph.findRootParents(log4jCore);
        assertEquals(1, rootParents.size());
        assertEquals(starter.gav(), rootParents.get(0).gav());
    }
}
