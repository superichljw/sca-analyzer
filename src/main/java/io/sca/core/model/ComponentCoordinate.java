package io.sca.core.model;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.Objects;

/**
 * Maven artifact coordinates paired with its Package URL (PURL).
 */
public record ComponentCoordinate(
        String groupId,
        String artifactId,
        String version,
        String purl
) {
    public ComponentCoordinate {
        Objects.requireNonNull(groupId, "groupId must not be null");
        Objects.requireNonNull(artifactId, "artifactId must not be null");
        Objects.requireNonNull(version, "version must not be null");
        if (groupId.isBlank()) {
            throw new IllegalArgumentException("groupId must not be blank");
        }
        if (artifactId.isBlank()) {
            throw new IllegalArgumentException("artifactId must not be blank");
        }
        if (version.isBlank()) {
            throw new IllegalArgumentException("version must not be blank");
        }
        if (purl == null || purl.isBlank()) {
            purl = buildMavenPurl(groupId, artifactId, version);
        }
    }

    public static ComponentCoordinate of(String groupId, String artifactId, String version) {
        return new ComponentCoordinate(groupId, artifactId, version, buildMavenPurl(groupId, artifactId, version));
    }

    public static ComponentCoordinate fromPurl(String purl) {
        Objects.requireNonNull(purl, "purl must not be null");
        String trimmed = purl.trim();
        if (!trimmed.startsWith("pkg:maven/")) {
            throw new IllegalArgumentException("Unsupported PURL (expected pkg:maven/...): " + purl);
        }
        String withoutScheme = trimmed.substring("pkg:maven/".length());
        int qualifierIdx = withoutScheme.indexOf('?');
        if (qualifierIdx >= 0) {
            withoutScheme = withoutScheme.substring(0, qualifierIdx);
        }
        int subpathIdx = withoutScheme.indexOf('#');
        if (subpathIdx >= 0) {
            withoutScheme = withoutScheme.substring(0, subpathIdx);
        }
        int atIdx = withoutScheme.lastIndexOf('@');
        if (atIdx < 0) {
            throw new IllegalArgumentException("Maven PURL is missing version (@): " + purl);
        }
        String coordsPart = withoutScheme.substring(0, atIdx);
        String version = urlDecode(withoutScheme.substring(atIdx + 1));

        int slashIdx = coordsPart.indexOf('/');
        if (slashIdx <= 0 || slashIdx == coordsPart.length() - 1) {
            throw new IllegalArgumentException("Maven PURL must contain groupId/artifactId: " + purl);
        }
        String groupId = urlDecode(coordsPart.substring(0, slashIdx));
        String artifactId = urlDecode(coordsPart.substring(slashIdx + 1));
        return new ComponentCoordinate(groupId, artifactId, version, trimmed);
    }

    public String groupArtifact() {
        return groupId + ":" + artifactId;
    }

    public String gav() {
        return groupId + ":" + artifactId + ":" + version;
    }

    public ComponentCoordinate withVersion(String newVersion) {
        return ComponentCoordinate.of(groupId, artifactId, newVersion);
    }

    private static String buildMavenPurl(String groupId, String artifactId, String version) {
        return "pkg:maven/" + groupId + "/" + artifactId + "@" + version;
    }

    private static String urlDecode(String value) {
        return URLDecoder.decode(value, StandardCharsets.UTF_8);
    }
}
