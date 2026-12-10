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
 * Generates a self-contained single-file HTML report for {@link ScaReport}.
 */
public final class HtmlReportGenerator implements ReportGenerator {

    private static final String CSS = """
            *, *::before, *::after { box-sizing: border-box; }
            body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; margin: 0; padding: 24px; color: #1f2937; background: #f3f4f6; line-height: 1.5; }
            .container { width: 100%; max-width: 1440px; margin: 0 auto; background: #ffffff; padding: 28px; border-radius: 10px; box-shadow: 0 1px 4px rgba(0,0,0,0.08); }
            h1 { margin-top: 0; font-size: 24px; color: #111827; }
            h2 { margin-top: 28px; margin-bottom: 12px; font-size: 18px; color: #111827; border-bottom: 1px solid #e5e7eb; padding-bottom: 8px; }
            .meta { color: #4b5563; font-size: 14px; margin-bottom: 20px; overflow-wrap: anywhere; }
            .cards { display: flex; flex-wrap: wrap; gap: 12px; margin-bottom: 20px; }
            .card { flex: 1 1 140px; min-width: 130px; padding: 14px 16px; border-radius: 8px; background: #f9fafb; border: 1px solid #e5e7eb; }
            .card .label { font-size: 12px; color: #6b7280; text-transform: uppercase; letter-spacing: 0.02em; }
            .card .value { font-size: 22px; font-weight: 700; margin-top: 4px; color: #111827; }
            .table-wrap { width: 100%; overflow-x: auto; margin-top: 12px; border: 1px solid #e5e7eb; border-radius: 6px; background: #ffffff; }
            table { width: 100%; min-width: 980px; table-layout: fixed; border-collapse: collapse; font-size: 13px; background: #ffffff; }
            th, td { border-bottom: 1px solid #e5e7eb; border-right: 1px solid #e5e7eb; padding: 10px; text-align: left; vertical-align: top; overflow-wrap: anywhere; word-break: break-word; }
            th:last-child, td:last-child { border-right: none; }
            tbody tr:last-child td { border-bottom: none; }
            thead th { background: #f3f4f6; font-weight: 600; color: #111827; }
            tbody tr:nth-child(even) { background: #f9fafb; }
            code { background: #f3f4f6; padding: 1px 5px; border-radius: 4px; font-size: 12px; font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; overflow-wrap: anywhere; word-break: break-word; white-space: normal; }
            .badge { display: inline-block; max-width: 100%; padding: 3px 8px; border-radius: 6px; font-size: 11px; font-weight: 700; line-height: 1.35; color: #ffffff; white-space: normal; overflow-wrap: anywhere; text-align: center; }
            .sev-CRITICAL { background: #dc2626; }
            .sev-HIGH { background: #ea580c; }
            .sev-MEDIUM { background: #d97706; }
            .sev-LOW { background: #2563eb; }
            .sev-UNKNOWN { background: #6b7280; }
            .strat-UPGRADE_PARENT, .strat-OVERRIDE_SAFE { background: #16a34a; }
            .strat-OVERRIDE_BREAKING_WARNING { background: #dc2626; }
            .strat-OVERRIDE_UNVERIFIED { background: #d97706; }
            .strat-NO_FIX_AVAILABLE { background: #6b7280; }
            .compat-PASS { color: #15803d; font-weight: 700; }
            .compat-BREAKING { color: #b91c1c; font-weight: 700; }
            .compat-UNVERIFIED { color: #92400e; font-weight: 600; }
            .usage-list { margin: 0; padding-left: 16px; }
            .usage-list li { margin-bottom: 4px; overflow-wrap: anywhere; word-break: break-word; }
            .usage-list li:last-child { margin-bottom: 0; }
            .tag-breaking { display: inline-block; background: #dc2626; color: #ffffff; font-size: 10px; font-weight: 700; padding: 1px 5px; border-radius: 4px; margin-right: 4px; vertical-align: middle; }
            .muted { color: #6b7280; }
            .breaking-box { margin-top: 8px; padding: 8px 10px; background: #fef2f2; border: 1px solid #fecaca; border-left: 3px solid #dc2626; border-radius: 4px; overflow-wrap: anywhere; }
            .breaking-box details summary { cursor: pointer; font-weight: 600; color: #991b1b; }
            .breaking-box ul { margin: 6px 0 0 16px; padding: 0; }
            .breaking-box li { margin-bottom: 3px; }
            .empty { padding: 16px; background: #ecfdf5; color: #065f46; border: 1px solid #a7f3d0; border-radius: 8px; font-weight: 500; }
            """;

    @Override
    public ReportFormat format() {
        return ReportFormat.HTML;
    }

    @Override
    public String generate(ScaReport report) {
        Objects.requireNonNull(report, "report must not be null");
        String projectName = report.projectName() != null ? report.projectName() : "Unknown Project";
        String projectVersion = report.projectVersion() != null ? report.projectVersion() : "";

        Map<String, List<SourceUsage>> libraryUsagesByGav = collectLibraryUsagesByGav(report);

        StringBuilder html = new StringBuilder();
        html.append("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n")
                .append("  <meta charset=\"UTF-8\" />\n")
                .append("  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\" />\n")
                .append("  <title>SCA Report - ").append(escapeHtml(projectName)).append("</title>\n")
                .append("  <style>\n").append(CSS).append("  </style>\n")
                .append("</head>\n<body>\n<div class=\"container\">\n");

        html.append("<h1>SCA Vulnerability &amp; Safe Upgrade Report</h1>\n");
        html.append("<div class=\"meta\"><strong>Project:</strong> ")
                .append(escapeHtml(projectName));
        if (!projectVersion.isBlank()) {
            html.append(" <code>").append(escapeHtml(projectVersion)).append("</code>");
        }
        html.append(" &nbsp;|&nbsp; <strong>Analyzed At:</strong> ")
                .append(escapeHtml(String.valueOf(report.analyzedAt())))
                .append("</div>\n");

        html.append("<div class=\"cards\">\n");
        appendCard(html, "Total Components", String.valueOf(report.totalComponents()));
        appendCard(html, "Scanned / Excluded", report.scannedComponents() + " / " + report.excludedComponents());
        appendCard(html, "Critical", String.valueOf(report.countBySeverity(Severity.CRITICAL)));
        appendCard(html, "High", String.valueOf(report.countBySeverity(Severity.HIGH)));
        appendCard(html, "Medium", String.valueOf(report.countBySeverity(Severity.MEDIUM)));
        appendCard(html, "Low", String.valueOf(report.countBySeverity(Severity.LOW)));
        html.append("</div>\n");

        if (!report.hasVulnerabilities()) {
            html.append("<div class=\"empty\">No known vulnerabilities were detected.</div>\n");
            html.append("</div></body></html>\n");
            return html.toString();
        }

        html.append("<h2>Verified Upgrade Recommendations</h2>\n");
        html.append("<div class=\"table-wrap\"><table>\n");
        html.append("<colgroup>")
                .append("<col style=\"width:13%\"/>")
                .append("<col style=\"width:16%\"/>")
                .append("<col style=\"width:11%\"/>")
                .append("<col style=\"width:8%\"/>")
                .append("<col style=\"width:18%\"/>")
                .append("<col style=\"width:11%\"/>")
                .append("<col style=\"width:23%\"/>")
                .append("</colgroup>\n");
        html.append("<thead><tr>")
                .append("<th>Strategy</th><th>Target Component</th><th>Upgrade</th>")
                .append("<th>Binary Compat</th><th>Used in Source</th><th>Resolves</th><th>Details</th>")
                .append("</tr></thead><tbody>\n");
        for (UpgradeRecommendation rec : report.recommendations()) {
            String upgrade = rec.recommendedVersion() != null
                    ? "<code>" + escapeHtml(rec.currentVersion()) + "</code> &rarr; <code>"
                    + escapeHtml(rec.recommendedVersion()) + "</code>"
                    : "<code>" + escapeHtml(rec.currentVersion()) + "</code> &rarr; N/A";
            String compat = rec.compatibilityResult().checked()
                    ? (rec.binaryCompatible() ? "PASS" : "BREAKING")
                    : "UNVERIFIED";

            List<SourceUsage> combinedUsages = mergeUsages(
                    rec.compatibilityResult().affectedSourceUsages(),
                    libraryUsagesByGav.getOrDefault(rec.vulnerableComponent().gav(), List.of())
            );

            html.append("<tr>");
            html.append("<td><span class=\"badge strat-").append(rec.strategy()).append("\">")
                    .append(rec.strategy()).append("</span></td>");
            html.append("<td><code>").append(escapeHtml(rec.targetGroupArtifact())).append("</code></td>");
            html.append("<td>").append(upgrade).append("</td>");
            html.append("<td><span class=\"compat-").append(compat).append("\">").append(compat).append("</span></td>");
            html.append("<td>").append(renderSourceUsagesHtml(combinedUsages)).append("</td>");
            html.append("<td>").append(escapeHtml(String.join(", ", rec.resolvedVulnerabilityIds()))).append("</td>");
            html.append("<td>").append(escapeHtml(rec.reason()));

            if (!rec.compatibilityResult().breakingChanges().isEmpty()) {
                html.append("<div class=\"breaking-box\"><details><summary>Breaking Changes (")
                        .append(rec.compatibilityResult().breakingChanges().size())
                        .append(")</summary><ul>");
                for (String change : rec.compatibilityResult().breakingChanges()) {
                    html.append("<li><code>").append(escapeHtml(change)).append("</code></li>");
                }
                html.append("</ul></details></div>");
            }
            html.append("</td></tr>\n");
        }
        html.append("</tbody></table></div>\n");

        html.append("<h2>Vulnerability Findings</h2>\n");
        html.append("<div class=\"table-wrap\"><table>\n");
        html.append("<colgroup>")
                .append("<col style=\"width:10%\"/>")
                .append("<col style=\"width:12%\"/>")
                .append("<col style=\"width:15%\"/>")
                .append("<col style=\"width:8%\"/>")
                .append("<col style=\"width:14%\"/>")
                .append("<col style=\"width:16%\"/>")
                .append("<col style=\"width:9%\"/>")
                .append("<col style=\"width:16%\"/>")
                .append("</colgroup>\n");
        html.append("<thead><tr>")
                .append("<th>Severity</th><th>ID</th><th>Affected Component</th>")
                .append("<th>Type</th><th>Root Parent(s)</th><th>Used in Source</th><th>Fixed Versions</th><th>Summary</th>")
                .append("</tr></thead><tbody>\n");
        for (VulnerabilityFinding f : report.findings()) {
            String parents = f.rootParents().isEmpty()
                    ? "-"
                    : f.rootParents().stream().map(ComponentCoordinate::gav).collect(Collectors.joining(", "));
            String fixed = f.fixedVersions().isEmpty() ? "-" : String.join(", ", f.fixedVersions());
            String cvss = f.cvssScore() != null ? " (" + f.cvssScore() + ")" : "";

            html.append("<tr>");
            html.append("<td><span class=\"badge sev-").append(f.severity()).append("\">")
                    .append(f.severity()).append(escapeHtml(cvss)).append("</span></td>");
            html.append("<td><code>").append(escapeHtml(f.displayId())).append("</code></td>");
            html.append("<td><code>").append(escapeHtml(f.affectedComponent().gav())).append("</code></td>");
            html.append("<td>").append(f.dependencyType()).append("</td>");
            html.append("<td>").append(escapeHtml(parents)).append("</td>");
            html.append("<td>").append(renderSourceUsagesHtml(f.sourceUsages())).append("</td>");
            html.append("<td>").append(escapeHtml(fixed)).append("</td>");
            html.append("<td>").append(escapeHtml(f.summary())).append("</td>");
            html.append("</tr>\n");
        }
        html.append("</tbody></table></div>\n");

        html.append("</div></body></html>\n");
        return html.toString();
    }

    private static Map<String, List<SourceUsage>> collectLibraryUsagesByGav(ScaReport report) {
        Map<String, List<SourceUsage>> map = new LinkedHashMap<>();
        for (VulnerabilityFinding finding : report.findings()) {
            if (!finding.sourceUsages().isEmpty()) {
                map.putIfAbsent(finding.affectedComponent().gav(), finding.sourceUsages());
            }
        }
        return map;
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

    private static String renderSourceUsagesHtml(List<SourceUsage> usages) {
        if (usages == null || usages.isEmpty()) {
            return "<span class=\"muted\">-</span>";
        }
        StringBuilder sb = new StringBuilder();
        sb.append("<ul class=\"usage-list\">");
        for (SourceUsage usage : usages) {
            sb.append("<li>");
            if (usage.breakingApi()) {
                sb.append("<span class=\"tag-breaking\">BREAKING</span>");
            }
            sb.append("<code>").append(escapeHtml(usage.filePath())).append(':').append(usage.lineNumber()).append("</code>");
            if (!usage.symbol().isBlank()) {
                sb.append(" <span class=\"muted\">(").append(escapeHtml(usage.symbol())).append(")</span>");
            }
            sb.append("</li>");
        }
        sb.append("</ul>");
        return sb.toString();
    }

    private static void appendCard(StringBuilder html, String label, String value) {
        html.append("<div class=\"card\"><div class=\"label\">")
                .append(escapeHtml(label))
                .append("</div><div class=\"value\">")
                .append(escapeHtml(value))
                .append("</div></div>\n");
    }

    private static String escapeHtml(String value) {
        if (value == null) {
            return "";
        }
        return value
                .replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
                .replace("\"", "&quot;")
                .replace("'", "&#39;");
    }
}
