package io.sca.core.sbom;

import io.sca.core.model.ComponentCoordinate;

import java.util.List;
import java.util.Objects;

/**
 * Parsed output from a CycloneDX SBOM document.
 */
public record SbomParseResult(
        String projectName,
        String projectVersion,
        ComponentCoordinate rootComponent,
        List<ComponentCoordinate> components,
        DependencyGraph dependencyGraph
) {
    public SbomParseResult {
        components = components == null ? List.of() : List.copyOf(components);
        Objects.requireNonNull(dependencyGraph, "dependencyGraph must not be null");
    }
}
