package io.sca.core.resolver;

import org.apache.maven.artifact.versioning.ComparableVersion;

import java.util.Collection;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Maven version comparison, pre-release filtering, and safe minimum version calculation
 * powered by {@link ComparableVersion}.
 */
public final class VersionUtils {

    private static final Pattern PRE_RELEASE_PATTERN = Pattern.compile(
            "(?i)(^|[.\\-_])(snapshot|alpha|beta|rc|cr|m\\d+|ea|preview|dev|b\\d+)([.\\-_\\d]*$)"
    );
    private static final Pattern MAJOR_MINOR_PATTERN = Pattern.compile("^(\\d+)(?:\\.(\\d+))?");

    private VersionUtils() {
    }

    public static int compare(String v1, String v2) {
        return new ComparableVersion(v1).compareTo(new ComparableVersion(v2));
    }

    public static boolean isGreaterThan(String candidate, String baseline) {
        return compare(candidate, baseline) > 0;
    }

    public static boolean isGreaterThanOrEqual(String candidate, String baseline) {
        return compare(candidate, baseline) >= 0;
    }

    public static boolean isPreRelease(String version) {
        if (version == null || version.isBlank()) {
            return true;
        }
        String lower = version.trim().toLowerCase(Locale.ROOT);
        if (lower.endsWith("-snapshot")) {
            return true;
        }
        return PRE_RELEASE_PATTERN.matcher(lower).find();
    }

    public static Optional<Integer> parseMajorVersion(String version) {
        if (version == null || version.isBlank()) {
            return Optional.empty();
        }
        Matcher matcher = MAJOR_MINOR_PATTERN.matcher(version.trim());
        if (matcher.find()) {
            try {
                return Optional.of(Integer.parseInt(matcher.group(1)));
            } catch (NumberFormatException ignored) {
                return Optional.empty();
            }
        }
        return Optional.empty();
    }

    public static String majorMinorKey(String version) {
        if (version == null || version.isBlank()) {
            return "";
        }
        Matcher matcher = MAJOR_MINOR_PATTERN.matcher(version.trim());
        if (matcher.find()) {
            String major = matcher.group(1);
            String minor = matcher.group(2) != null ? matcher.group(2) : "0";
            return major + "." + minor;
        }
        return version.trim();
    }

    public static boolean isMajorUpgrade(String currentVersion, String targetVersion) {
        Optional<Integer> currentMajor = parseMajorVersion(currentVersion);
        Optional<Integer> targetMajor = parseMajorVersion(targetVersion);
        return currentMajor.isPresent()
                && targetMajor.isPresent()
                && targetMajor.get() > currentMajor.get();
    }

    /**
     * Given the current vulnerable version and per-vulnerability fixed-version lists,
     * determines the minimum version strictly greater than {@code currentVersion} that
     * remediates all reported vulnerabilities.
     *
     * <p>For each vulnerability, the smallest fixed version strictly greater than {@code currentVersion}
     * is selected (ignoring older maintenance branches). Across all vulnerabilities, the highest
     * of those per-vulnerability fixes is returned.</p>
     */
    public static Optional<String> computeMinimumSafeVersion(
            String currentVersion,
            List<List<String>> perVulnerabilityFixedVersions
    ) {
        String requiredMin = null;
        for (List<String> fixedVersions : perVulnerabilityFixedVersions) {
            if (fixedVersions == null || fixedVersions.isEmpty()) {
                continue;
            }
            Optional<String> smallestFixAboveCurrent = fixedVersions.stream()
                    .filter(v -> v != null && !v.isBlank())
                    .filter(v -> isGreaterThan(v, currentVersion))
                    .min(Comparator.comparing(ComparableVersion::new));

            if (smallestFixAboveCurrent.isPresent()) {
                String fix = smallestFixAboveCurrent.get();
                if (requiredMin == null || isGreaterThan(fix, requiredMin)) {
                    requiredMin = fix;
                }
            }
        }
        return Optional.ofNullable(requiredMin);
    }

    /**
     * Filters candidate versions strictly greater than {@code currentVersion},
     * excluding pre-releases unless {@code currentVersion} itself is a pre-release,
     * and returns them sorted in ascending Maven version order.
     */
    public static List<String> filterUpgradeCandidates(String currentVersion, Collection<String> availableVersions) {
        boolean allowPreRelease = isPreRelease(currentVersion);
        return availableVersions.stream()
                .filter(v -> v != null && !v.isBlank())
                .filter(v -> isGreaterThan(v, currentVersion))
                .filter(v -> allowPreRelease || !isPreRelease(v))
                .distinct()
                .sorted(Comparator.comparing(ComparableVersion::new))
                .toList();
    }
}
