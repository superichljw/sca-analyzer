package io.sca.core.model;

/**
 * Recommended remediation strategy determined by the Stage 3 verification pipeline.
 */
public enum UpgradeStrategy {
    /**
     * Priority 1: Upgrading a direct parent dependency naturally resolves the vulnerable transitive dependency to a safe version.
     */
    UPGRADE_PARENT,

    /**
     * Priority 2: Directly upgrading or overriding the vulnerable artifact passed binary compatibility verification without breaking changes.
     */
    OVERRIDE_SAFE,

    /**
     * Priority 2 (Warning): Directly upgrading or overriding the vulnerable artifact introduced binary incompatibilities or major breaking changes.
     */
    OVERRIDE_BREAKING_WARNING,

    /**
     * A safe candidate version exists, but binary compatibility verification was disabled or could not download/compare JARs.
     */
    OVERRIDE_UNVERIFIED,

    /**
     * No patched version satisfying all known vulnerabilities could be identified.
     */
    NO_FIX_AVAILABLE
}
