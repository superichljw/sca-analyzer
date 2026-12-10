package io.sca.core;

import java.util.Objects;

/**
 * Remote Maven repository definition (e.g., Maven Central or an internal Nexus/Artifactory repository).
 */
public record RepositoryConfig(
        String id,
        String url,
        String username,
        String password
) {
    public static final String MAVEN_CENTRAL_ID = "central";
    public static final String MAVEN_CENTRAL_URL = "https://repo1.maven.org/maven2/";

    public RepositoryConfig {
        Objects.requireNonNull(id, "id must not be null");
        Objects.requireNonNull(url, "url must not be null");
        if (id.isBlank()) {
            throw new IllegalArgumentException("repository id must not be blank");
        }
        if (url.isBlank()) {
            throw new IllegalArgumentException("repository url must not be blank");
        }
        url = normalizeUrl(url);
    }

    public static RepositoryConfig mavenCentral() {
        return new RepositoryConfig(MAVEN_CENTRAL_ID, MAVEN_CENTRAL_URL, null, null);
    }

    public static RepositoryConfig of(String id, String url) {
        return new RepositoryConfig(id, url, null, null);
    }

    public static RepositoryConfig of(String id, String url, String username, String password) {
        return new RepositoryConfig(id, url, username, password);
    }

    public boolean hasAuthentication() {
        return username != null && !username.isBlank();
    }

    private static String normalizeUrl(String rawUrl) {
        String trimmed = rawUrl.trim();
        return trimmed.endsWith("/") ? trimmed : trimmed + "/";
    }
}
