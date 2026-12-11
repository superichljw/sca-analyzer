package io.sca.core.sbom;

import io.sca.core.ScaException;
import io.sca.core.model.ComponentCoordinate;
import org.cyclonedx.Version;
import org.cyclonedx.exception.GeneratorException;
import org.cyclonedx.generators.BomGeneratorFactory;
import org.cyclonedx.model.Bom;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.Dependency;
import org.cyclonedx.model.Metadata;

import java.time.Instant;
import java.util.Date;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;

/**
 * Serializes an {@link SbomParseResult} into a standard CycloneDX 1.5 JSON SBOM document.
 *
 * <p>If the {@link SbomParseResult} originated from an existing CycloneDX JSON file
 * ({@link SbomParseResult#rawSbomJson()}), the original raw JSON is returned verbatim.</p>
 */
public final class CycloneDxSbomSerializer {

    private CycloneDxSbomSerializer() {
    }

    /**
     * Returns the raw original SBOM JSON if present, or generates a standard CycloneDX 1.5
     * JSON SBOM from the extracted components and dependency graph.
     */
    public static String toJson(SbomParseResult parsed) {
        Objects.requireNonNull(parsed, "parsed must not be null");
        if (parsed.rawSbomJson() != null && !parsed.rawSbomJson().isBlank()) {
            return parsed.rawSbomJson();
        }
        return generateCycloneDxJson(parsed);
    }

    /**
     * Generates a minimal CycloneDX 1.5 JSON SBOM containing only project metadata
     * (used as a safe fallback when a report was constructed manually without SBOM data).
     */
    public static String minimalJson(String projectName, String projectVersion, Instant timestamp) {
        Bom bom = new Bom();
        bom.setSerialNumber("urn:uuid:" + UUID.randomUUID());
        bom.setVersion(1);

        Metadata metadata = new Metadata();
        metadata.setTimestamp(Date.from(timestamp != null ? timestamp : Instant.now()));
        Component root = new Component();
        root.setType(Component.Type.APPLICATION);
        root.setName(isNonBlank(projectName) ? projectName : "unknown-project");
        if (isNonBlank(projectVersion)) {
            root.setVersion(projectVersion);
        }
        metadata.setComponent(root);
        bom.setMetadata(metadata);

        return serializeBom(bom);
    }

    private static String generateCycloneDxJson(SbomParseResult parsed) {
        Bom bom = new Bom();
        bom.setSerialNumber("urn:uuid:" + UUID.randomUUID());
        bom.setVersion(1);

        DependencyGraph graph = parsed.dependencyGraph();
        String rootRef = graph.rootRef().orElse(null);

        Metadata metadata = new Metadata();
        metadata.setTimestamp(Date.from(Instant.now()));

        Component rootComp = buildRootComponent(parsed, rootRef);
        if (rootComp != null) {
            metadata.setComponent(rootComp);
        }
        bom.setMetadata(metadata);

        Set<String> emittedRefs = new LinkedHashSet<>();
        if (rootComp != null && isNonBlank(rootComp.getBomRef())) {
            emittedRefs.add(rootComp.getBomRef());
        }

        for (ComponentCoordinate coord : parsed.components()) {
            Component comp = new Component();
            comp.setType(Component.Type.LIBRARY);
            comp.setGroup(coord.groupId());
            comp.setName(coord.artifactId());
            comp.setVersion(coord.version());
            comp.setPurl(coord.purl());
            comp.setBomRef(coord.purl());
            bom.addComponent(comp);
            emittedRefs.add(coord.purl());
        }

        Map<String, Set<String>> forwardEdges = graph.forwardEdges();
        Set<String> emittedDependencyNodes = new LinkedHashSet<>();

        for (Map.Entry<String, Set<String>> entry : forwardEdges.entrySet()) {
            String parentRef = entry.getKey();
            Dependency dep = new Dependency(parentRef);
            for (String childRef : entry.getValue()) {
                dep.addDependency(new Dependency(childRef));
            }
            bom.addDependency(dep);
            emittedDependencyNodes.add(parentRef);
        }

        // Also register leaf components without outgoing edges for completeness
        for (String ref : emittedRefs) {
            if (!emittedDependencyNodes.contains(ref)) {
                bom.addDependency(new Dependency(ref));
            }
        }

        return serializeBom(bom);
    }

    private static Component buildRootComponent(SbomParseResult parsed, String rootRef) {
        ComponentCoordinate rootCoord = parsed.rootComponent();
        if (rootCoord == null && !isNonBlank(parsed.projectName()) && !isNonBlank(rootRef)) {
            return null;
        }
        Component root = new Component();
        root.setType(Component.Type.APPLICATION);
        if (rootCoord != null) {
            root.setGroup(rootCoord.groupId());
            root.setName(rootCoord.artifactId());
            root.setVersion(rootCoord.version());
            root.setPurl(rootCoord.purl());
            root.setBomRef(isNonBlank(rootRef) ? rootRef : rootCoord.purl());
        } else {
            root.setName(isNonBlank(parsed.projectName()) ? parsed.projectName() : "application");
            if (isNonBlank(parsed.projectVersion())) {
                root.setVersion(parsed.projectVersion());
            }
            if (isNonBlank(rootRef)) {
                root.setBomRef(rootRef);
            }
        }
        return root;
    }

    private static String serializeBom(Bom bom) {
        try {
            return BomGeneratorFactory.createJson(Version.VERSION_15, bom).toJsonString();
        } catch (GeneratorException e) {
            throw new ScaException("Failed to serialize CycloneDX JSON SBOM: " + e.getMessage(), e);
        }
    }

    private static boolean isNonBlank(String value) {
        return value != null && !value.isBlank();
    }
}
