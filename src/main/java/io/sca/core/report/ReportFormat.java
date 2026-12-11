package io.sca.core.report;

import java.util.Locale;

/**
 * Supported SCA report output formats.
 */
public enum ReportFormat {
    JSON("sca-report.json"),
    MARKDOWN("sca-report.md"),
    HTML("sca-report.html"),
    SBOM("sbom.json");

    private final String defaultFileName;

    ReportFormat(String defaultFileName) {
        this.defaultFileName = defaultFileName;
    }

    public String defaultFileName() {
        return defaultFileName;
    }

    public static ReportFormat fromString(String value) {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException("Report format must not be blank");
        }
        return switch (value.trim().toLowerCase(Locale.ROOT)) {
            case "json" -> JSON;
            case "md", "markdown" -> MARKDOWN;
            case "html", "htm" -> HTML;
            case "sbom", "bom", "cyclonedx" -> SBOM;
            default -> throw new IllegalArgumentException("Unsupported report format: " + value);
        };
    }
}
