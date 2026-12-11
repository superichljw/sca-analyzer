package io.sca.core.report;

import io.sca.core.model.ComponentCoordinate;
import io.sca.core.model.ScaReport;
import io.sca.core.model.Severity;
import io.sca.core.model.SourceUsage;
import io.sca.core.model.UpgradeRecommendation;
import io.sca.core.model.VulnerabilityFinding;

import java.util.ArrayList;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Generates a self-contained single-file HTML report for {@link ScaReport},
 * with collapsible sections (collapsed by default), section visibility toggles,
 * collapsible source usage lists, and interactive severity filtering via the summary cards at the top.
 */
public final class HtmlReportGenerator implements ReportGenerator {

    private static final String CSS = """
            *, *::before, *::after { box-sizing: border-box; }
            body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; margin: 0; padding: 24px; color: #1f2937; background: #f3f4f6; line-height: 1.5; }
            .container { width: 100%; max-width: 1440px; margin: 0 auto; background: #ffffff; padding: 28px; border-radius: 10px; box-shadow: 0 1px 4px rgba(0,0,0,0.08); }
            h1 { margin-top: 0; font-size: 24px; color: #111827; }
            .count-pill { font-size: 12px; font-weight: 600; color: #4b5563; background: #f3f4f6; border: 1px solid #e5e7eb; border-radius: 999px; padding: 2px 10px; }
            .meta { color: #4b5563; font-size: 14px; margin-bottom: 20px; overflow-wrap: anywhere; }
            .cards { display: flex; flex-wrap: wrap; gap: 12px; margin-bottom: 16px; }
            .card { flex: 1 1 140px; min-width: 130px; padding: 14px 16px; border-radius: 8px; background: #f9fafb; border: 2px solid #e5e7eb; text-align: left; font: inherit; color: inherit; }
            .card .label { font-size: 12px; color: #6b7280; text-transform: uppercase; letter-spacing: 0.02em; display: block; }
            .card .value { font-size: 22px; font-weight: 700; margin-top: 4px; color: #111827; display: block; }
            .card-filter { cursor: pointer; appearance: none; transition: border-color 0.15s ease, background-color 0.15s ease, box-shadow 0.15s ease, transform 0.1s ease; }
            .card-filter:hover { border-color: #9ca3af; box-shadow: 0 2px 6px rgba(0,0,0,0.08); transform: translateY(-1px); }
            .card-filter:focus-visible { outline: 2px solid #2563eb; outline-offset: 2px; }
            .card-filter.active { box-shadow: 0 2px 8px rgba(0,0,0,0.08); }
            .card-filter[data-filter="ALL"].active { border-color: #2563eb; background: #eff6ff; }
            .card-filter[data-filter="CRITICAL"].active { border-color: #dc2626; background: #fef2f2; }
            .card-filter[data-filter="CRITICAL"].active .value { color: #b91c1c; }
            .card-filter[data-filter="HIGH"].active { border-color: #ea580c; background: #fff7ed; }
            .card-filter[data-filter="HIGH"].active .value { color: #c2410c; }
            .card-filter[data-filter="MEDIUM"].active { border-color: #d97706; background: #fffbeb; }
            .card-filter[data-filter="MEDIUM"].active .value { color: #b45309; }
            .card-filter[data-filter="LOW"].active { border-color: #2563eb; background: #eff6ff; }
            .card-filter[data-filter="LOW"].active .value { color: #1d4ed8; }
            .section-toolbar { display: flex; flex-wrap: wrap; align-items: center; gap: 10px; margin-bottom: 16px; padding: 10px 14px; background: #f9fafb; border: 1px solid #e5e7eb; border-radius: 8px; }
            .toolbar-label { font-size: 12px; font-weight: 700; color: #6b7280; text-transform: uppercase; letter-spacing: 0.03em; margin-right: 4px; }
            .section-btn { display: inline-flex; align-items: center; gap: 8px; padding: 7px 14px; border-radius: 6px; border: 2px solid #d1d5db; background: #ffffff; color: #1f2937; font: inherit; font-size: 13px; font-weight: 600; cursor: pointer; appearance: none; transition: border-color 0.15s ease, background-color 0.15s ease, color 0.15s ease, box-shadow 0.15s ease; }
            .section-btn:hover { border-color: #9ca3af; background: #f3f4f6; }
            .section-btn:focus-visible { outline: 2px solid #2563eb; outline-offset: 2px; }
            .section-btn.active { border-color: #2563eb; background: #2563eb; color: #ffffff; box-shadow: 0 2px 6px rgba(37,99,235,0.22); }
            .section-btn .btn-count { font-size: 11px; font-weight: 700; padding: 1px 7px; border-radius: 999px; background: #f3f4f6; color: #374151; }
            .section-btn.active .btn-count { background: rgba(255,255,255,0.22); color: #ffffff; }
            .filter-hint { font-size: 12px; color: #6b7280; margin-left: auto; }
            details.report-section { margin-top: 16px; border: 1px solid #e5e7eb; border-radius: 8px; background: #ffffff; overflow: hidden; }
            details.report-section[hidden] { display: none; }
            details.report-section > summary.section-header { list-style: none; cursor: pointer; padding: 14px 18px; background: #f9fafb; display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap; user-select: none; transition: background-color 0.15s ease; }
            details.report-section > summary.section-header::-webkit-details-marker { display: none; }
            details.report-section > summary.section-header:hover { background: #f3f4f6; }
            details.report-section[open] > summary.section-header { border-bottom: 1px solid #e5e7eb; }
            .section-title-group { display: inline-flex; align-items: center; gap: 10px; font-size: 17px; font-weight: 700; color: #111827; }
            .chevron { display: inline-block; width: 14px; font-size: 13px; color: #6b7280; transition: transform 0.15s ease; text-align: center; }
            details.report-section[open] > summary.section-header .chevron { transform: rotate(90deg); color: #111827; }
            .section-body { padding: 14px 16px 16px; }
            .table-wrap { width: 100%; overflow-x: auto; border: 1px solid #e5e7eb; border-radius: 6px; background: #ffffff; }
            table { width: 100%; min-width: 980px; table-layout: fixed; border-collapse: collapse; font-size: 13px; background: #ffffff; }
            th, td { border-bottom: 1px solid #e5e7eb; border-right: 1px solid #e5e7eb; padding: 10px; text-align: left; vertical-align: top; overflow-wrap: anywhere; word-break: break-word; }
            th:last-child, td:last-child { border-right: none; }
            tbody tr:last-child td { border-bottom: none; }
            thead th { background: #f3f4f6; font-weight: 600; color: #111827; }
            tbody tr:nth-child(even) { background: #f9fafb; }
            tr[hidden] { display: none; }
            .empty-filter-row td { text-align: center; color: #6b7280; padding: 18px; background: #f9fafb; font-style: italic; }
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
            details.usage-box { padding: 6px 8px; background: #f9fafb; border: 1px solid #e5e7eb; border-radius: 5px; }
            details.usage-box.usage-box-breaking { background: #fef2f2; border-color: #fecaca; border-left: 3px solid #dc2626; }
            details.usage-box > summary { cursor: pointer; font-weight: 600; font-size: 12px; color: #1f2937; user-select: none; }
            details.usage-box.usage-box-breaking > summary { color: #991b1b; }
            .usage-list { margin: 6px 0 0 0; padding-left: 16px; max-height: 240px; overflow-y: auto; }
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

    private static final String FILTER_SCRIPT = """
            (function() {
              var severityButtons = Array.prototype.slice.call(document.querySelectorAll('.card-filter'));
              var sectionButtons = Array.prototype.slice.call(document.querySelectorAll('.section-btn'));
              var recSection = document.getElementById('section-recommendations');
              var findingSection = document.getElementById('section-findings');
              var recRows = Array.prototype.slice.call(document.querySelectorAll('#recommendations-table tbody tr[data-severities]'));
              var findingRows = Array.prototype.slice.call(document.querySelectorAll('#findings-table tbody tr[data-severity]'));
              var recEmpty = document.getElementById('rec-empty-row');
              var findingEmpty = document.getElementById('finding-empty-row');
              var recCount = document.getElementById('rec-count');
              var findingCount = document.getElementById('finding-count');
              var recBtnCount = document.getElementById('btn-rec-count');
              var findingBtnCount = document.getElementById('btn-finding-count');
              var activeFilter = 'ALL';
              var activeSection = 'ALL';

              function updateTable(rows, emptyRow, countEl, btnCountEl, filter, predicate) {
                var visible = 0;
                for (var i = 0; i < rows.length; i++) {
                  var show = filter === 'ALL' || predicate(rows[i], filter);
                  rows[i].hidden = !show;
                  if (show) visible++;
                }
                if (emptyRow) {
                  emptyRow.hidden = visible > 0;
                }
                if (countEl) {
                  countEl.textContent = filter === 'ALL'
                    ? 'Total ' + rows.length
                    : 'Showing ' + visible + ' of ' + rows.length + ' (' + filter + ')';
                }
                if (btnCountEl) {
                  btnCountEl.textContent = String(visible);
                }
              }

              function applyFilter(filter) {
                activeFilter = filter;
                for (var i = 0; i < severityButtons.length; i++) {
                  var isActive = severityButtons[i].getAttribute('data-filter') === filter;
                  severityButtons[i].classList.toggle('active', isActive);
                  severityButtons[i].setAttribute('aria-pressed', isActive ? 'true' : 'false');
                }
                updateTable(recRows, recEmpty, recCount, recBtnCount, filter, function(row, sev) {
                  var list = (row.getAttribute('data-severities') || '').split(' ');
                  return list.indexOf(sev) !== -1;
                });
                updateTable(findingRows, findingEmpty, findingCount, findingBtnCount, filter, function(row, sev) {
                  return row.getAttribute('data-severity') === sev;
                });
              }

              function applySection(section) {
                activeSection = section;
                for (var i = 0; i < sectionButtons.length; i++) {
                  var isActive = sectionButtons[i].getAttribute('data-section') === section;
                  sectionButtons[i].classList.toggle('active', isActive);
                  sectionButtons[i].setAttribute('aria-pressed', isActive ? 'true' : 'false');
                }
                if (recSection) {
                  var showRec = section === 'ALL' || section === 'RECOMMENDATIONS';
                  recSection.hidden = !showRec;
                  if (section === 'RECOMMENDATIONS') {
                    recSection.open = true;
                  }
                }
                if (findingSection) {
                  var showFindings = section === 'ALL' || section === 'FINDINGS';
                  findingSection.hidden = !showFindings;
                  if (section === 'FINDINGS') {
                    findingSection.open = true;
                  }
                }
              }

              for (var i = 0; i < severityButtons.length; i++) {
                severityButtons[i].addEventListener('click', function() {
                  var selected = this.getAttribute('data-filter') || 'ALL';
                  if (selected === activeFilter && selected !== 'ALL') {
                    applyFilter('ALL');
                  } else {
                    applyFilter(selected);
                  }
                });
              }

              for (var j = 0; j < sectionButtons.length; j++) {
                sectionButtons[j].addEventListener('click', function() {
                  var selected = this.getAttribute('data-section') || 'ALL';
                  if (selected === activeSection) {
                    applySection('ALL');
                  } else {
                    applySection(selected);
                  }
                });
              }

              applyFilter('ALL');
              applySection('ALL');
            })();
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
        boolean hasVulns = report.hasVulnerabilities();

        Map<String, List<SourceUsage>> libraryUsagesByGav = collectLibraryUsagesByGav(report);
        Map<String, Set<Severity>> severitiesByGav = collectSeveritiesByGav(report);
        Map<String, Severity> severityByVulnId = collectSeverityByVulnId(report);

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
        if (hasVulns) {
            appendFilterCard(html, "Total Components", String.valueOf(report.totalComponents()), "ALL", true);
            appendCard(html, "Scanned / Excluded", report.scannedComponents() + " / " + report.excludedComponents());
            appendFilterCard(html, "Critical", String.valueOf(report.countBySeverity(Severity.CRITICAL)), "CRITICAL", false);
            appendFilterCard(html, "High", String.valueOf(report.countBySeverity(Severity.HIGH)), "HIGH", false);
            appendFilterCard(html, "Medium", String.valueOf(report.countBySeverity(Severity.MEDIUM)), "MEDIUM", false);
            appendFilterCard(html, "Low", String.valueOf(report.countBySeverity(Severity.LOW)), "LOW", false);
        } else {
            appendCard(html, "Total Components", String.valueOf(report.totalComponents()));
            appendCard(html, "Scanned / Excluded", report.scannedComponents() + " / " + report.excludedComponents());
            appendCard(html, "Critical", String.valueOf(report.countBySeverity(Severity.CRITICAL)));
            appendCard(html, "High", String.valueOf(report.countBySeverity(Severity.HIGH)));
            appendCard(html, "Medium", String.valueOf(report.countBySeverity(Severity.MEDIUM)));
            appendCard(html, "Low", String.valueOf(report.countBySeverity(Severity.LOW)));
        }
        html.append("</div>\n");

        if (!hasVulns) {
            html.append("<div class=\"empty\">No known vulnerabilities were detected.</div>\n");
            html.append("</div></body></html>\n");
            return html.toString();
        }

        html.append("<div class=\"section-toolbar\">\n")
                .append("  <span class=\"toolbar-label\">Section</span>\n")
                .append("  <button type=\"button\" class=\"section-btn\" data-section=\"RECOMMENDATIONS\" aria-pressed=\"false\">")
                .append("<span>Recommendations</span><span class=\"btn-count\" id=\"btn-rec-count\">")
                .append(report.recommendations().size()).append("</span></button>\n")
                .append("  <button type=\"button\" class=\"section-btn\" data-section=\"FINDINGS\" aria-pressed=\"false\">")
                .append("<span>Findings</span><span class=\"btn-count\" id=\"btn-finding-count\">")
                .append(report.findings().size()).append("</span></button>\n")
                .append("  <span class=\"filter-hint\">Click a section button to focus (click again to restore both), or click a section header to expand/collapse.</span>\n")
                .append("</div>\n");

        html.append("<details class=\"report-section\" id=\"section-recommendations\">\n");
        html.append("<summary class=\"section-header\">")
                .append("<span class=\"section-title-group\"><span class=\"chevron\" aria-hidden=\"true\">&#9654;</span>")
                .append("<span>Verified Upgrade Recommendations</span></span>")
                .append("<span class=\"count-pill\" id=\"rec-count\">Total ")
                .append(report.recommendations().size()).append("</span>")
                .append("</summary>\n");
        html.append("<div class=\"section-body\"><div class=\"table-wrap\"><table id=\"recommendations-table\">\n");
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
            String recSeverities = resolveRecommendationSeverities(rec, severityByVulnId, severitiesByGav);

            html.append("<tr data-severities=\"").append(escapeHtml(recSeverities)).append("\">");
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
        html.append("<tr class=\"empty-filter-row\" id=\"rec-empty-row\" hidden><td colspan=\"7\">No recommendations match the selected severity filter.</td></tr>\n");
        html.append("</tbody></table></div></div>\n</details>\n");

        html.append("<details class=\"report-section\" id=\"section-findings\">\n");
        html.append("<summary class=\"section-header\">")
                .append("<span class=\"section-title-group\"><span class=\"chevron\" aria-hidden=\"true\">&#9654;</span>")
                .append("<span>Vulnerability Findings</span></span>")
                .append("<span class=\"count-pill\" id=\"finding-count\">Total ")
                .append(report.findings().size()).append("</span>")
                .append("</summary>\n");
        html.append("<div class=\"section-body\"><div class=\"table-wrap\"><table id=\"findings-table\">\n");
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

            html.append("<tr data-severity=\"").append(f.severity().name()).append("\">");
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
        html.append("<tr class=\"empty-filter-row\" id=\"finding-empty-row\" hidden><td colspan=\"8\">No findings match the selected severity filter.</td></tr>\n");
        html.append("</tbody></table></div></div>\n</details>\n");

        html.append("</div>\n<script>\n").append(FILTER_SCRIPT).append("</script>\n</body></html>\n");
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

    private static Map<String, Set<Severity>> collectSeveritiesByGav(ScaReport report) {
        Map<String, Set<Severity>> map = new LinkedHashMap<>();
        for (VulnerabilityFinding finding : report.findings()) {
            map.computeIfAbsent(finding.affectedComponent().gav(), k -> EnumSet.noneOf(Severity.class))
                    .add(finding.severity());
        }
        return map;
    }

    private static Map<String, Severity> collectSeverityByVulnId(ScaReport report) {
        Map<String, Severity> map = new LinkedHashMap<>();
        for (VulnerabilityFinding finding : report.findings()) {
            map.putIfAbsent(finding.displayId(), finding.severity());
            map.putIfAbsent(finding.id(), finding.severity());
        }
        return map;
    }

    private static String resolveRecommendationSeverities(
            UpgradeRecommendation rec,
            Map<String, Severity> severityByVulnId,
            Map<String, Set<Severity>> severitiesByGav
    ) {
        Set<Severity> severities = EnumSet.noneOf(Severity.class);
        for (String id : rec.resolvedVulnerabilityIds()) {
            Severity sev = severityByVulnId.get(id);
            if (sev != null) {
                severities.add(sev);
            }
        }
        if (severities.isEmpty()) {
            severities.addAll(severitiesByGav.getOrDefault(rec.vulnerableComponent().gav(), Set.of()));
        }
        return severities.stream().map(Enum::name).collect(Collectors.joining(" "));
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
        long breakingCount = usages.stream().filter(SourceUsage::breakingApi).count();
        Set<String> distinctFiles = new LinkedHashSet<>();
        for (SourceUsage usage : usages) {
            distinctFiles.add(usage.filePath());
        }
        int totalCount = usages.size();
        int fileCount = distinctFiles.size();

        StringBuilder sb = new StringBuilder();
        sb.append("<details class=\"usage-box")
                .append(breakingCount > 0 ? " usage-box-breaking" : "")
                .append("\"><summary>");
        if (breakingCount > 0) {
            sb.append("<span class=\"tag-breaking\">BREAKING</span>");
        }
        sb.append(totalCount).append(totalCount == 1 ? " usage" : " usages")
                .append(" (").append(fileCount).append(fileCount == 1 ? " file" : " files");
        if (breakingCount > 0) {
            sb.append(", ").append(breakingCount).append(" breaking");
        }
        sb.append(")</summary><ul class=\"usage-list\">");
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
        sb.append("</ul></details>");
        return sb.toString();
    }

    private static void appendCard(StringBuilder html, String label, String value) {
        html.append("<div class=\"card\"><div class=\"label\">")
                .append(escapeHtml(label))
                .append("</div><div class=\"value\">")
                .append(escapeHtml(value))
                .append("</div></div>\n");
    }

    private static void appendFilterCard(
            StringBuilder html,
            String label,
            String value,
            String filterValue,
            boolean active
    ) {
        html.append("<button type=\"button\" class=\"card card-filter")
                .append(active ? " active" : "")
                .append("\" data-filter=\"").append(escapeHtml(filterValue))
                .append("\" aria-pressed=\"").append(active ? "true" : "false")
                .append("\"><span class=\"label\">")
                .append(escapeHtml(label))
                .append("</span><span class=\"value\">")
                .append(escapeHtml(value))
                .append("</span></button>\n");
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
