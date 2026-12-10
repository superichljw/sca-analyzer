package io.sca.core.report;

import io.sca.core.ScaException;
import io.sca.core.model.ScaReport;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Objects;

/**
 * Renders an {@link ScaReport} into a specific output format.
 */
public interface ReportGenerator {

    ReportFormat format();

    String generate(ScaReport report);

    default Path writeTo(ScaReport report, Path outputFile) {
        Objects.requireNonNull(report, "report must not be null");
        Objects.requireNonNull(outputFile, "outputFile must not be null");
        String rendered = generate(report);
        try {
            if (outputFile.getParent() != null) {
                Files.createDirectories(outputFile.getParent());
            }
            Files.writeString(outputFile, rendered, StandardCharsets.UTF_8);
            return outputFile;
        } catch (IOException e) {
            throw new ScaException("Failed to write " + format() + " report to " + outputFile, e);
        }
    }
}
