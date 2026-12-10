package io.sca.core.model;

import java.util.List;
import java.util.Objects;

/**
 * Verified upgrade recommendation for remediating vulnerabilities on a component.
 */
public record UpgradeRecommendation(
        UpgradeStrategy strategy,
        ComponentCoordinate targetComponent,
        String currentVersion,
        String recommendedVersion,
        ComponentCoordinate vulnerableComponent,
        boolean binaryCompatible,
        CompatibilityResult compatibilityResult,
        String reason,
        List<String> resolvedVulnerabilityIds
) {
    public UpgradeRecommendation {
        Objects.requireNonNull(strategy, "strategy must not be null");
        Objects.requireNonNull(targetComponent, "targetComponent must not be null");
        Objects.requireNonNull(currentVersion, "currentVersion must not be null");
        Objects.requireNonNull(vulnerableComponent, "vulnerableComponent must not be null");
        compatibilityResult = compatibilityResult == null
                ? CompatibilityResult.notChecked("Compatibility check not performed")
                : compatibilityResult;
        reason = reason == null ? "" : reason;
        resolvedVulnerabilityIds = resolvedVulnerabilityIds == null ? List.of() : List.copyOf(resolvedVulnerabilityIds);
    }

    /**
     * Convenience accessor formatted as {@code groupId:artifactId}.
     */
    public String targetGroupArtifact() {
        return targetComponent.groupArtifact();
    }
}
