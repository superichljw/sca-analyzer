package io.sca.core.model;

import java.util.List;

/**
 * Outcome of bytecode binary/source compatibility verification (via japicmp) between two artifact versions,
 * optionally enriched with concrete source-file references in the analyzed project.
 */
public record CompatibilityResult(
        boolean checked,
        boolean binaryCompatible,
        boolean sourceCompatible,
        List<String> breakingChanges,
        String summary,
        List<SourceUsage> affectedSourceUsages
) {
    public CompatibilityResult {
        breakingChanges = breakingChanges == null ? List.of() : List.copyOf(breakingChanges);
        summary = summary == null ? "" : summary;
        affectedSourceUsages = affectedSourceUsages == null ? List.of() : List.copyOf(affectedSourceUsages);
    }

    public CompatibilityResult(
            boolean checked,
            boolean binaryCompatible,
            boolean sourceCompatible,
            List<String> breakingChanges,
            String summary
    ) {
        this(checked, binaryCompatible, sourceCompatible, breakingChanges, summary, List.of());
    }

    public static CompatibilityResult compatible(String summary) {
        return new CompatibilityResult(true, true, true, List.of(), summary, List.of());
    }

    public static CompatibilityResult incompatible(
            boolean binaryCompatible,
            boolean sourceCompatible,
            List<String> breakingChanges,
            String summary
    ) {
        return new CompatibilityResult(true, binaryCompatible, sourceCompatible, breakingChanges, summary, List.of());
    }

    public static CompatibilityResult incompatible(
            boolean binaryCompatible,
            boolean sourceCompatible,
            List<String> breakingChanges,
            String summary,
            List<SourceUsage> affectedSourceUsages
    ) {
        return new CompatibilityResult(
                true, binaryCompatible, sourceCompatible, breakingChanges, summary, affectedSourceUsages
        );
    }

    public static CompatibilityResult notChecked(String reason) {
        return new CompatibilityResult(false, false, false, List.of(), reason, List.of());
    }
}
