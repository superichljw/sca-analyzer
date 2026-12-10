package io.sca.core.vuln;

import java.util.HashMap;
import java.util.Map;
import java.util.OptionalDouble;

/**
 * Computes CVSS v3.0 / v3.1 base scores from vector strings (e.g., {@code CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H})
 * as returned in Google OSV {@code severity[].score} fields.
 */
final class CvssV3Calculator {

    private CvssV3Calculator() {
    }

    static OptionalDouble calculateBaseScore(String scoreOrVector) {
        if (scoreOrVector == null || scoreOrVector.isBlank()) {
            return OptionalDouble.empty();
        }
        String trimmed = scoreOrVector.trim();

        // Direct numeric score fallback
        try {
            double numeric = Double.parseDouble(trimmed);
            if (numeric >= 0.0 && numeric <= 10.0) {
                return OptionalDouble.of(numeric);
            }
        } catch (NumberFormatException ignored) {
            // Expected for CVSS vector strings
        }

        if (!trimmed.startsWith("CVSS:3.0/") && !trimmed.startsWith("CVSS:3.1/")) {
            return OptionalDouble.empty();
        }

        Map<String, String> metrics = new HashMap<>();
        String[] parts = trimmed.split("/");
        for (int i = 1; i < parts.length; i++) {
            String[] kv = parts[i].split(":", 2);
            if (kv.length == 2) {
                metrics.put(kv[0], kv[1]);
            }
        }

        Double av = attackVector(metrics.get("AV"));
        Double ac = attackComplexity(metrics.get("AC"));
        String scope = metrics.get("S");
        Double pr = privilegesRequired(metrics.get("PR"), scope);
        Double ui = userInteraction(metrics.get("UI"));
        Double c = impact(metrics.get("C"));
        Double i = impact(metrics.get("I"));
        Double a = impact(metrics.get("A"));

        if (av == null || ac == null || pr == null || ui == null || c == null || i == null || a == null || scope == null) {
            return OptionalDouble.empty();
        }

        double iss = 1.0 - ((1.0 - c) * (1.0 - i) * (1.0 - a));
        double impactScore;
        if ("U".equals(scope)) {
            impactScore = 6.42 * iss;
        } else if ("C".equals(scope)) {
            impactScore = 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15);
        } else {
            return OptionalDouble.empty();
        }

        if (impactScore <= 0.0) {
            return OptionalDouble.of(0.0);
        }

        double exploitability = 8.22 * av * ac * pr * ui;
        double raw = "U".equals(scope)
                ? Math.min(impactScore + exploitability, 10.0)
                : Math.min(1.08 * (impactScore + exploitability), 10.0);

        return OptionalDouble.of(roundUp(raw));
    }

    private static double roundUp(double value) {
        int intInput = (int) Math.round(value * 100000.0);
        if ((intInput % 10000) == 0) {
            return intInput / 100000.0;
        }
        return (Math.floor(intInput / 10000.0) + 1.0) / 10.0;
    }

    private static Double attackVector(String v) {
        if (v == null) return null;
        return switch (v) {
            case "N" -> 0.85;
            case "A" -> 0.62;
            case "L" -> 0.55;
            case "P" -> 0.20;
            default -> null;
        };
    }

    private static Double attackComplexity(String v) {
        if (v == null) return null;
        return switch (v) {
            case "L" -> 0.77;
            case "H" -> 0.44;
            default -> null;
        };
    }

    private static Double privilegesRequired(String v, String scope) {
        if (v == null || scope == null) return null;
        boolean changed = "C".equals(scope);
        return switch (v) {
            case "N" -> 0.85;
            case "L" -> changed ? 0.68 : 0.62;
            case "H" -> changed ? 0.50 : 0.27;
            default -> null;
        };
    }

    private static Double userInteraction(String v) {
        if (v == null) return null;
        return switch (v) {
            case "N" -> 0.85;
            case "R" -> 0.62;
            default -> null;
        };
    }

    private static Double impact(String v) {
        if (v == null) return null;
        return switch (v) {
            case "H" -> 0.56;
            case "L" -> 0.22;
            case "N" -> 0.0;
            default -> null;
        };
    }
}
