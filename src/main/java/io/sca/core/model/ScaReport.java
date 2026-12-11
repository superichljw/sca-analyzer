package io.sca.core.model;

import com.fasterxml.jackson.annotation.JsonIgnore;

import java.time.Instant;
import java.util.List;
import java.util.Objects;

/**
 * Top-level SCA analysis result returned by {@link io.sca.core.ScaAnalyzer}.
 */
public record ScaReport(
        Instant analyzedAt,
        String projectName,
        String projectVersion,
        int totalComponents,
        int scannedComponents,
        int excludedComponents,
        List<VulnerabilityFinding> findings,
        List<UpgradeRecommendation> recommendations,
        @JsonIgnore String sbomJson
) {
    public ScaReport {
        analyzedAt = analyzedAt == null ? Instant.now() : analyzedAt;
        findings = findings == null ? List.of() : List.copyOf(findings);
        recommendations = recommendations == null ? List.of() : List.copyOf(recommendations);
    }

    public ScaReport(
            Instant analyzedAt,
            String projectName,
            String projectVersion,
            int totalComponents,
            int scannedComponents,
            int excludedComponents,
            List<VulnerabilityFinding> findings,
            List<UpgradeRecommendation> recommendations
    ) {
        this(
                analyzedAt,
                projectName,
                projectVersion,
                totalComponents,
                scannedComponents,
                excludedComponents,
                findings,
                recommendations,
                null
        );
    }

    public boolean hasVulnerabilities() {
        return !findings.isEmpty();
    }

    public long countBySeverity(Severity severity) {
        Objects.requireNonNull(severity, "severity must not be null");
        return findings.stream()
                .filter(finding -> finding.severity() == severity)
                .count();
    }

    public boolean hasBreakingRecommendations() {
        return recommendations.stream()
                .anyMatch(rec -> rec.strategy() == UpgradeStrategy.OVERRIDE_BREAKING_WARNING);
    }
}
