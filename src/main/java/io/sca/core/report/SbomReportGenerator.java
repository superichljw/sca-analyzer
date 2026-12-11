package io.sca.core.report;

import io.sca.core.model.ScaReport;
import io.sca.core.sbom.CycloneDxSbomSerializer;

import java.util.Objects;

/**
 * Outputs the original CycloneDX SBOM JSON (when analyzed from {@code --sbom}) or the
 * generated CycloneDX 1.5 JSON SBOM (when analyzed from Maven {@code pom.xml} or Gradle).
 */
public final class SbomReportGenerator implements ReportGenerator {

    @Override
    public ReportFormat format() {
        return ReportFormat.SBOM;
    }

    @Override
    public String generate(ScaReport report) {
        Objects.requireNonNull(report, "report must not be null");
        if (report.sbomJson() != null && !report.sbomJson().isBlank()) {
            return report.sbomJson();
        }
        return CycloneDxSbomSerializer.minimalJson(
                report.projectName(),
                report.projectVersion(),
                report.analyzedAt()
        );
    }
}
