package io.sca.core.resolver;

import io.sca.core.model.ComponentCoordinate;

import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Abstraction over Maven repository operations used during Stage 3 simulation and compatibility verification.
 */
public interface ArtifactResolver {

    /**
     * Lists versions strictly newer than {@code currentVersion} available in the configured remote repositories
     * (via {@code maven-metadata.xml}), sorted in ascending Maven version order.
     */
    List<String> listAvailableVersions(String groupId, String artifactId, String currentVersion);

    /**
     * Resolves the transitive dependency graph of {@code rootArtifact} in memory and returns
     * a map of {@code groupId:artifactId -> resolvedVersion} for all resolved dependencies.
     */
    Map<String, String> resolveTransitiveDependencies(ComponentCoordinate rootArtifact);

    /**
     * Resolves (downloads if needed) the JAR artifact into the local repository cache and returns its path.
     */
    Optional<Path> resolveJar(ComponentCoordinate artifact);
}
