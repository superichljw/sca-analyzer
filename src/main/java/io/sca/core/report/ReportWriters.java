package io.sca.core.report;

import io.sca.core.model.ScaReport;

import java.nio.file.Path;
import java.util.Collection;
import java.util.EnumMap;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/**
 * Facade for rendering and writing {@link ScaReport} files across supported {@link ReportFormat}s.
 */
public final class ReportWriters {

    private static final Map<ReportFormat, ReportGenerator> GENERATORS = new EnumMap<>(ReportFormat.class);

    static {
        GENERATORS.put(ReportFormat.JSON, new JsonReportGenerator());
        GENERATORS.put(ReportFormat.MARKDOWN, new MarkdownReportGenerator());
        GENERATORS.put(ReportFormat.HTML, new HtmlReportGenerator());
        GENERATORS.put(ReportFormat.SBOM, new SbomReportGenerator());
    }

    private ReportWriters() {
    }

    public static ReportGenerator forFormat(ReportFormat format) {
        Objects.requireNonNull(format, "format must not be null");
        ReportGenerator generator = GENERATORS.get(format);
        if (generator == null) {
            throw new IllegalArgumentException("No generator registered for format: " + format);
        }
        return generator;
    }

    public static String generate(ScaReport report, ReportFormat format) {
        return forFormat(format).generate(report);
    }

    public static Map<ReportFormat, Path> writeAll(
            ScaReport report,
            Path outputDirectory,
            Collection<ReportFormat> formats
    ) {
        Objects.requireNonNull(report, "report must not be null");
        Objects.requireNonNull(outputDirectory, "outputDirectory must not be null");
        Objects.requireNonNull(formats, "formats must not be null");

        Map<ReportFormat, Path> written = new LinkedHashMap<>();
        for (ReportFormat format : formats) {
            ReportGenerator generator = forFormat(format);
            Path target = outputDirectory.resolve(format.defaultFileName());
            written.put(format, generator.writeTo(report, target));
        }
        return Map.copyOf(written);
    }
}
