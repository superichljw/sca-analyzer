package io.sca.core.report;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import io.sca.core.ScaException;
import io.sca.core.model.ScaReport;

import java.io.IOException;
import java.util.Objects;

/**
 * Generates a formatted JSON representation of an {@link ScaReport}.
 */
public final class JsonReportGenerator implements ReportGenerator {

    private final ObjectMapper objectMapper;

    public JsonReportGenerator() {
        this.objectMapper = new ObjectMapper()
                .registerModule(new JavaTimeModule())
                .disable(SerializationFeature.WRITE_DATES_AS_TIMESTAMPS);
    }

    @Override
    public ReportFormat format() {
        return ReportFormat.JSON;
    }

    @Override
    public String generate(ScaReport report) {
        Objects.requireNonNull(report, "report must not be null");
        try {
            return objectMapper.writerWithDefaultPrettyPrinter().writeValueAsString(report);
        } catch (IOException e) {
            throw new ScaException("Failed to serialize ScaReport to JSON", e);
        }
    }
}
