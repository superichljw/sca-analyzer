package io.sca.core.report;

import io.sca.core.model.ComponentCoordinate;
import io.sca.core.model.ScaReport;
import io.sca.core.model.Severity;
import io.sca.core.model.SourceUsage;
import io.sca.core.model.UpgradeRecommendation;
import io.sca.core.model.VulnerabilityFinding;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.stream.Collectors;

/**
 * Generates a GitHub-Flavored Markdown SCA report suitable for CI logs and Pull Request comments.
 */
public final class MarkdownReportGenerator implements ReportGenerator {

    @Override
    public ReportFormat format() {
        return ReportFormat.MARKDOWN;
    }

    @Override
    public String generate(ScaReport report) {
        Objects.requireNonNull(report, "report must not be null");
        StringBuilder md = new StringBuilder();

        Map<String, List<SourceUsage>> libraryUsagesByGav = new LinkedHashMap<>();
        for (VulnerabilityFinding finding : report.findings()) {
            if (!finding.sourceUsages().isEmpty()) {
                libraryUsagesByGav.putIfAbsent(finding.affectedComponent().gav(), finding.sourceUsages());
            }
        }

        String projectTitle = report.projectName() != null ? report.projectName() : "Unknown Project";
        if (report.projectVersion() != null && !report.projectVersion().isBlank()) {
            projectTitle += " `" + report.projectVersion() + "`";
        }

        md.append("# SCA Vulnerability & Safe Upgrade Report\n\n");
        md.append("- **Project:** ").append(projectTitle).append('\n');
        md.append("- **Analyzed At:** ").append(report.analyzedAt()).append('\n');
        md.append("- **Components:** ").append(report.totalComponents())
                .append(" total (").append(report.scannedComponents()).append(" scanned, ")
                .append(report.excludedComponents()).append(" excluded)\n");
        md.append("- **Findings:** ").append(report.findings().size())
                .append(" (CRITICAL: ").append(report.countBySeverity(Severity.CRITICAL))
                .append(", HIGH: ").append(report.countBySeverity(Severity.HIGH))
                .append(", MEDIUM: ").append(report.countBySeverity(Severity.MEDIUM))
                .append(", LOW: ").append(report.countBySeverity(Severity.LOW)).append(")\n\n");

        if (!report.hasVulnerabilities()) {
            md.append("No known vulnerabilities were detected.\n");
            return md.toString();
        }

        md.append("## Verified Upgrade Recommendations\n\n");
        if (report.recommendations().isEmpty()) {
            md.append("_No upgrade recommendations generated._\n\n");
        } else {
            md.append("| Strategy | Target Component | Current -> Recommended | Binary Compat | Used in Source | Resolves | Reason |\n");
            md.append("| :--- | :--- | :--- | :---: | :--- | :--- | :--- |\n");
            for (UpgradeRecommendation rec : report.recommendations()) {
                String target = rec.targetGroupArtifact();
                String versions = rec.recommendedVersion() != null
                        ? "`" + rec.currentVersion() + "` -> `" + rec.recommendedVersion() + "`"
                        : "`" + rec.currentVersion() + "` -> _N/A_";
                String compat = rec.compatibilityResult().checked()
                        ? (rec.binaryCompatible() ? "PASS" : "BREAKING")
                        : "UNVERIFIED";
                List<SourceUsage> combinedUsages = mergeUsages(
                        rec.compatibilityResult().affectedSourceUsages(),
                        libraryUsagesByGav.getOrDefault(rec.vulnerableComponent().gav(), List.of())
                );
                String usedInSource = formatSourceUsagesMarkdown(combinedUsages);
                String vulns = String.join(", ", rec.resolvedVulnerabilityIds());
                md.append("| `").append(rec.strategy()).append("` | `")
                        .append(escapePipe(target)).append("` | ")
                        .append(versions).append(" | ")
                        .append(compat).append(" | ")
                        .append(usedInSource).append(" | ")
                        .append(escapePipe(vulns)).append(" | ")
                        .append(escapePipe(rec.reason())).append(" |\n");
            }
            md.append('\n');

            for (UpgradeRecommendation rec : report.recommendations()) {
                if (!rec.compatibilityResult().breakingChanges().isEmpty()) {
                    md.append("### Breaking Changes Warning: `")
                            .append(rec.targetGroupArtifact())
                            .append("` (").append(rec.currentVersion()).append(" -> ")
                            .append(rec.recommendedVersion()).append(")\n\n");
                    for (String change : rec.compatibilityResult().breakingChanges()) {
                        md.append("- `").append(change).append("`\n");
                    }
                    md.append('\n');
                }
            }
        }

        md.append("## Vulnerability Findings\n\n");
        md.append("| Severity | ID | Component | Dependency Type | Root Parent(s) | Used in Source | Fixed Versions | Summary |\n");
        md.append("| :---: | :--- | :--- | :---: | :--- | :--- | :--- | :--- |\n");
        for (VulnerabilityFinding f : report.findings()) {
            String parents = f.rootParents().isEmpty()
                    ? "-"
                    : f.rootParents().stream().map(ComponentCoordinate::gav).collect(Collectors.joining(", "));
            String usedInSource = formatSourceUsagesMarkdown(f.sourceUsages());
            String fixed = f.fixedVersions().isEmpty() ? "-" : String.join(", ", f.fixedVersions());
            String score = f.cvssScore() != null ? " (" + f.cvssScore() + ")" : "";
            md.append("| **").append(f.severity()).append("**").append(score)
                    .append(" | `").append(escapePipe(f.displayId())).append("` | `")
                    .append(escapePipe(f.affectedComponent().gav())).append("` | ")
                    .append(f.dependencyType()).append(" | ")
                    .append(escapePipe(parents)).append(" | ")
                    .append(usedInSource).append(" | ")
                    .append(escapePipe(fixed)).append(" | ")
                    .append(escapePipe(f.summary())).append(" |\n");
        }

        return md.toString();
    }

    private static List<SourceUsage> mergeUsages(List<SourceUsage> breakingUsages, List<SourceUsage> libraryUsages) {
        if (breakingUsages.isEmpty() && libraryUsages.isEmpty()) {
            return List.of();
        }
        Map<String, SourceUsage> merged = new LinkedHashMap<>();
        for (SourceUsage usage : breakingUsages) {
            merged.put(usage.filePath() + ":" + usage.lineNumber() + "|" + usage.symbol(), usage);
        }
        for (SourceUsage usage : libraryUsages) {
            merged.putIfAbsent(usage.filePath() + ":" + usage.lineNumber() + "|" + usage.symbol(), usage);
        }
        return new ArrayList<>(merged.values());
    }

    private static String formatSourceUsagesMarkdown(List<SourceUsage> usages) {
        if (usages == null || usages.isEmpty()) {
            return "-";
        }
        return usages.stream()
                .map(u -> {
                    String prefix = u.breakingApi() ? "**[BREAKING]** " : "";
                    String symbol = u.symbol().isBlank() ? "" : " (" + escapePipe(u.symbol()) + ")";
                    return prefix + "`" + escapePipe(u.filePath()) + ":" + u.lineNumber() + "`" + symbol;
                })
                .collect(Collectors.joining("<br/>"));
    }

    private static String escapePipe(String text) {
        if (text == null) {
            return "";
        }
        return text.replace("|", "\\|").replace("\r", "").replace("\n", " ");
    }
}
