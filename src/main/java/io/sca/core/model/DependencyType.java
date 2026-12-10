package io.sca.core.model;

/**
 * Classifies how a component is introduced into the target project's dependency graph.
 */
public enum DependencyType {
    /**
     * Declared directly by the root project.
     */
    DIRECT,

    /**
     * Pulled in transitively through one or more direct dependencies.
     */
    TRANSITIVE,

    /**
     * Graph relationship could not be determined from the SBOM.
     */
    UNKNOWN
}
