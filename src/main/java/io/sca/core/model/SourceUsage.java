package io.sca.core.model;

import java.util.Objects;

/**
 * Represents a concrete reference in the target project's source code to a class or member
 * belonging to a vulnerable library or a bytecode breaking change.
 */
public record SourceUsage(
        String filePath,
        int lineNumber,
        String symbol,
        String breakingChange,
        boolean breakingApi
) {
    public SourceUsage {
        Objects.requireNonNull(filePath, "filePath must not be null");
        if (lineNumber < 1) {
            throw new IllegalArgumentException("lineNumber must be >= 1");
        }
        symbol = symbol == null ? "" : symbol;
        breakingChange = breakingChange == null ? "" : breakingChange;
    }

    public SourceUsage(String filePath, int lineNumber, String symbol, String breakingChange) {
        this(filePath, lineNumber, symbol, breakingChange, breakingChange != null && !breakingChange.isBlank());
    }

    public static SourceUsage libraryUsage(String filePath, int lineNumber, String symbol) {
        return new SourceUsage(filePath, lineNumber, symbol, "", false);
    }

    public static SourceUsage breakingUsage(String filePath, int lineNumber, String symbol, String breakingChange) {
        return new SourceUsage(filePath, lineNumber, symbol, breakingChange, true);
    }

    public String toDisplayString() {
        String base = symbol.isBlank()
                ? filePath + ":" + lineNumber
                : filePath + ":" + lineNumber + " (" + symbol + ")";
        return breakingApi ? "[BREAKING] " + base : base;
    }
}
