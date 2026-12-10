package io.sca.core;

import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Objects;
import java.util.Set;

/**
 * Immutable configuration for {@link ScaAnalyzer}.
 */
public record ScaConfig(
        List<RepositoryConfig> repositories,
        boolean simulationEnabled,
        boolean compatibilityCheckEnabled,
        Set<String> excludedGroupIdPrefixes,
        boolean cacheEnabled,
        Path cacheDirectory,
        Duration cacheTtl,
        Path localMavenRepository,
        String osvApiUrl,
        Duration httpTimeout,
        int maxCandidateVersionsToSimulate,
        Path projectSourceRoot
) {
    public static final String DEFAULT_OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch";
    public static final Duration DEFAULT_CACHE_TTL = Duration.ofHours(24);
    public static final Duration DEFAULT_HTTP_TIMEOUT = Duration.ofSeconds(30);
    public static final int DEFAULT_MAX_CANDIDATE_VERSIONS = 10;

    public ScaConfig {
        Objects.requireNonNull(repositories, "repositories must not be null");
        if (repositories.isEmpty()) {
            throw new IllegalArgumentException("At least one remote repository must be configured");
        }
        repositories = List.copyOf(repositories);
        excludedGroupIdPrefixes = excludedGroupIdPrefixes == null
                ? Set.of()
                : Set.copyOf(excludedGroupIdPrefixes);
        Objects.requireNonNull(cacheDirectory, "cacheDirectory must not be null");
        Objects.requireNonNull(cacheTtl, "cacheTtl must not be null");
        Objects.requireNonNull(localMavenRepository, "localMavenRepository must not be null");
        Objects.requireNonNull(osvApiUrl, "osvApiUrl must not be null");
        Objects.requireNonNull(httpTimeout, "httpTimeout must not be null");
        if (osvApiUrl.isBlank()) {
            throw new IllegalArgumentException("osvApiUrl must not be blank");
        }
        if (maxCandidateVersionsToSimulate <= 0) {
            throw new IllegalArgumentException("maxCandidateVersionsToSimulate must be positive");
        }
        projectSourceRoot = projectSourceRoot != null ? projectSourceRoot.toAbsolutePath().normalize() : null;
    }

    public ScaConfig(
            List<RepositoryConfig> repositories,
            boolean simulationEnabled,
            boolean compatibilityCheckEnabled,
            Set<String> excludedGroupIdPrefixes,
            boolean cacheEnabled,
            Path cacheDirectory,
            Duration cacheTtl,
            Path localMavenRepository,
            String osvApiUrl,
            Duration httpTimeout,
            int maxCandidateVersionsToSimulate
    ) {
        this(
                repositories,
                simulationEnabled,
                compatibilityCheckEnabled,
                excludedGroupIdPrefixes,
                cacheEnabled,
                cacheDirectory,
                cacheTtl,
                localMavenRepository,
                osvApiUrl,
                httpTimeout,
                maxCandidateVersionsToSimulate,
                null
        );
    }

    public static Path defaultCacheDirectory() {
        return Path.of(System.getProperty("user.home"), ".my-sca", "cache");
    }

    public static Path defaultLocalMavenRepository() {
        return Path.of(System.getProperty("user.home"), ".my-sca", "m2");
    }

    /**
     * Checks whether a given Maven {@code groupId} matches any configured exclude prefix
     * (segment-aware: {@code com.company} matches {@code com.company} and {@code com.company.app},
     * but not {@code com.company2}).
     */
    public boolean isExcludedGroupId(String groupId) {
        if (groupId == null || excludedGroupIdPrefixes.isEmpty()) {
            return false;
        }
        for (String prefix : excludedGroupIdPrefixes) {
            String normalized = prefix.endsWith(".")
                    ? prefix.substring(0, prefix.length() - 1)
                    : prefix;
            if (!normalized.isEmpty()
                    && (groupId.equals(normalized) || groupId.startsWith(normalized + "."))) {
                return true;
            }
        }
        return false;
    }
}
