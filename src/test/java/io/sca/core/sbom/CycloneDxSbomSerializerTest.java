package io.sca.core.sbom;

import io.sca.core.model.ComponentCoordinate;
import io.sca.core.model.DependencyType;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CycloneDxSbomSerializerTest {

    @Test
    void preservesOriginalRawSbomJsonVerbatimWhenPresent() {
        String originalJson = """
                {
                  "bomFormat": "CycloneDX",
                  "specVersion": "1.5",
                  "version": 1,
                  "metadata": {
                    "component": {
                      "type": "application",
                      "group": "com.example",
                      "name": "demo-app",
                      "version": "1.0.0",
                      "bom-ref": "pkg:maven/com.example/demo-app@1.0.0"
                    }
                  },
                  "components": [
                    {
                      "type": "library",
                      "group": "org.slf4j",
                      "name": "slf4j-api",
                      "version": "2.0.16",
                      "purl": "pkg:maven/org.slf4j/slf4j-api@2.0.16",
                      "bom-ref": "pkg:maven/org.slf4j/slf4j-api@2.0.16"
                    }
                  ],
                  "dependencies": [
                    {
                      "ref": "pkg:maven/com.example/demo-app@1.0.0",
                      "dependsOn": ["pkg:maven/org.slf4j/slf4j-api@2.0.16"]
                    }
                  ]
                }
                """;

        CycloneDxSbomParser parser = new CycloneDxSbomParser();
        SbomParseResult parsed = parser.parse(new ByteArrayInputStream(originalJson.getBytes(StandardCharsets.UTF_8)));

        assertEquals(originalJson, parsed.rawSbomJson());
        assertEquals(originalJson, CycloneDxSbomSerializer.toJson(parsed));
    }

    @Test
    void serializesExtractedGraphToValidCycloneDx15JsonThatRoundTripsCleanly() {
        ComponentCoordinate root = ComponentCoordinate.of("com.example", "orders-service", "2.1.0");
        ComponentCoordinate parent = ComponentCoordinate.of("org.springframework.boot", "spring-boot-starter-web", "3.3.0");
        ComponentCoordinate transitive = ComponentCoordinate.of("com.fasterxml.jackson.core", "jackson-databind", "2.17.1");

        DependencyGraph graph = DependencyGraph.builder()
                .rootRef(root.purl())
                .registerComponent(root.purl(), root)
                .registerComponent(parent.purl(), parent)
                .registerComponent(transitive.purl(), transitive)
                .addEdge(root.purl(), parent.purl())
                .addEdge(parent.purl(), transitive.purl())
                .build();

        SbomParseResult extracted = new SbomParseResult(
                root.artifactId(),
                root.version(),
                root,
                List.of(parent, transitive),
                graph
        );

        String sbomJson = CycloneDxSbomSerializer.toJson(extracted);
        assertTrue(sbomJson.contains("\"bomFormat\" : \"CycloneDX\"") || sbomJson.contains("\"bomFormat\":\"CycloneDX\""));
        assertTrue(sbomJson.contains("\"specVersion\" : \"1.5\"") || sbomJson.contains("\"specVersion\":\"1.5\""));
        assertTrue(sbomJson.contains("spring-boot-starter-web"));
        assertTrue(sbomJson.contains("jackson-databind"));

        // Round-trip through CycloneDxSbomParser to verify full CycloneDX compliance
        CycloneDxSbomParser parser = new CycloneDxSbomParser();
        SbomParseResult reparsed = parser.parse(new ByteArrayInputStream(sbomJson.getBytes(StandardCharsets.UTF_8)));

        assertEquals("orders-service", reparsed.projectName());
        assertEquals("2.1.0", reparsed.projectVersion());
        assertEquals(2, reparsed.components().size());
        assertEquals(DependencyType.DIRECT, reparsed.dependencyGraph().classify(parent));
        assertEquals(DependencyType.TRANSITIVE, reparsed.dependencyGraph().classify(transitive));
        assertEquals(List.of(parent), reparsed.dependencyGraph().findRootParents(transitive));
    }
}
