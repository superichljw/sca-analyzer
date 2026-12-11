package io.sca.core;

import io.sca.core.compat.BinaryCompatibilityChecker;
import io.sca.core.compat.JapicmpCompatibilityChecker;
import io.sca.core.compat.SourceUsageScanner;
import io.sca.core.model.ComponentCoordinate;
import io.sca.core.model.ScaReport;
import io.sca.core.model.SourceUsage;
import io.sca.core.model.UpgradeRecommendation;
import io.sca.core.model.VulnerabilityFinding;
import io.sca.core.resolver.ArtifactResolver;
import io.sca.core.resolver.MavenArtifactResolver;
import io.sca.core.resolver.UpgradeAdvisor;
import io.sca.core.sbom.CycloneDxSbomParser;
import io.sca.core.sbom.CycloneDxSbomSerializer;
import io.sca.core.sbom.GradleProjectExtractor;
import io.sca.core.sbom.MavenPomExtractor;
import io.sca.core.sbom.SbomParseResult;
import io.sca.core.vuln.FileVulnerabilityCache;
import io.sca.core.vuln.OsvClient;
import io.sca.core.vuln.VulnerabilityCache;
import io.sca.core.vuln.VulnerabilityProvider;
import io.sca.core.vuln.VulnerabilityScanner;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * Primary public entry point for analyzing CycloneDX SBOMs, Maven {@code pom.xml} files,
 * Gradle projects ({@code build.gradle} / {@code build.gradle.kts}), or pre-parsed dependency
 * graphs to diagnose vulnerabilities and compute verified safe upgrade recommendations.
 */
public final class ScaAnalyzer {

    private static final Logger log = LoggerFactory.getLogger(ScaAnalyzer.class);

    private final ScaConfig config;
    private final CycloneDxSbomParser sbomParser;
    private final VulnerabilityScanner vulnerabilityScanner;
    private final ArtifactResolver artifactResolver;
    private final BinaryCompatibilityChecker compatibilityChecker;

    private ScaAnalyzer(
            ScaConfig config,
            VulnerabilityProvider vulnerabilityProvider,
            VulnerabilityCache cache,
            ArtifactResolver artifactResolver,
            BinaryCompatibilityChecker compatibilityChecker
    ) {
        this.config = Objects.requireNonNull(config, "config must not be null");
        this.sbomParser = new CycloneDxSbomParser();

        VulnerabilityProvider provider = vulnerabilityProvider != null
                ? vulnerabilityProvider
                : new OsvClient(config.osvApiUrl(), config.httpTimeout());
        VulnerabilityCache effectiveCache = cache != null
                ? cache
                : (config.cacheEnabled() ? new FileVulnerabilityCache(config.cacheDirectory(), config.cacheTtl()) : null);
        this.vulnerabilityScanner = new VulnerabilityScanner(config, provider, effectiveCache);

        this.artifactResolver = artifactResolver != null
                ? artifactResolver
                : new MavenArtifactResolver(config);
        this.compatibilityChecker = compatibilityChecker != null
                ? compatibilityChecker
                : new JapicmpCompatibilityChecker();
    }

    public static Builder builder() {
        return new Builder();
    }

    public ScaConfig config() {
        return config;
    }

    /**
     * Analyzes a CycloneDX JSON SBOM file located at {@code sbomPath}.
     */
    public ScaReport analyze(Path sbomPath) {
        Objects.requireNonNull(sbomPath, "sbomPath must not be null");
        if (!Files.exists(sbomPath)) {
            throw new ScaException("SBOM file does not exist: " + sbomPath);
        }
        if (!Files.isRegularFile(sbomPath)) {
            throw new ScaException("SBOM path is not a regular file: " + sbomPath);
        }
        try (InputStream inputStream = Files.newInputStream(sbomPath)) {
            return analyze(inputStream);
        } catch (IOException e) {
            throw new ScaException("Failed to read SBOM file: " + sbomPath, e);
        }
    }

    /**
     * Analyzes a Maven {@code pom.xml} directly by resolving its effective model (parent POMs,
     * properties, BOMs) and transitive dependency graph via Maven Resolver.
     */
    public ScaReport analyzePom(Path pomPath) {
        Objects.requireNonNull(pomPath, "pomPath must not be null");
        Path normalizedPom = pomPath.toAbsolutePath().normalize();
        MavenPomExtractor extractor = new MavenPomExtractor(config);
        SbomParseResult parsed = extractor.extract(normalizedPom);
        Path effectiveSourceRoot = config.projectSourceRoot() != null
                ? config.projectSourceRoot()
                : normalizedPom.getParent();
        return analyzeInternal(parsed, effectiveSourceRoot);
    }

    /**
     * Analyzes a Gradle project directory (or {@code build.gradle} / {@code build.gradle.kts} file)
     * directly by invoking the project's Gradle Wrapper with a temporary init script to export
     * the resolved {@code runtimeClasspath} dependency graph.
     */
    public ScaReport analyzeGradle(Path gradleProjectPath) {
        return analyzeGradle(gradleProjectPath, GradleProjectExtractor.DEFAULT_CONFIGURATION);
    }

    /**
     * Analyzes a Gradle project directory (or build script file) using the specified Gradle
     * configuration (e.g. {@code runtimeClasspath} or {@code compileClasspath}).
     */
    public ScaReport analyzeGradle(Path gradleProjectPath, String configurationName) {
        Objects.requireNonNull(gradleProjectPath, "gradleProjectPath must not be null");
        Path normalized = gradleProjectPath.toAbsolutePath().normalize();
        Path projectDir = Files.isRegularFile(normalized) ? normalized.getParent() : normalized;
        GradleProjectExtractor extractor = new GradleProjectExtractor();
        SbomParseResult parsed = extractor.extract(normalized, configurationName);
        Path effectiveSourceRoot = config.projectSourceRoot() != null
                ? config.projectSourceRoot()
                : projectDir;
        return analyzeInternal(parsed, effectiveSourceRoot);
    }

    /**
     * Analyzes a CycloneDX JSON SBOM from the provided {@link InputStream}.
     */
    public ScaReport analyze(InputStream sbomStream) {
        Objects.requireNonNull(sbomStream, "sbomStream must not be null");
        SbomParseResult parsed = sbomParser.parse(sbomStream);
        log.info("Parsed CycloneDX SBOM (project={} {}, {} Maven components)",
                parsed.projectName(), parsed.projectVersion(), parsed.components().size());
        return analyze(parsed);
    }

    /**
     * Analyzes a pre-constructed {@link SbomParseResult}.
     */
    public ScaReport analyze(SbomParseResult parsed) {
        return analyzeInternal(parsed, config.projectSourceRoot());
    }

    private ScaReport analyzeInternal(SbomParseResult parsed, Path sourceRoot) {
        Objects.requireNonNull(parsed, "parsed must not be null");
        Instant analyzedAt = Instant.now();

        // Stage 2: Filter excluded groupIds, check local cache, and query OSV batch API
        VulnerabilityScanner.ScanResult scanResult = vulnerabilityScanner.scan(
                parsed.components(),
                parsed.dependencyGraph()
        );
        log.info("Vulnerability diagnosis completed: {} scanned, {} excluded, {} findings",
                scanResult.scannedComponents(), scanResult.excludedComponents(), scanResult.findings().size());

        // Scan project source files once to locate concrete usages of vulnerable libraries AND breaking APIs
        SourceUsageScanner sourceUsageScanner = new SourceUsageScanner(sourceRoot);
        List<VulnerabilityFinding> enrichedFindings = enrichFindingsWithLibraryUsages(
                scanResult.findings(),
                sourceRoot,
                sourceUsageScanner
        );

        // Stage 3: Safe upgrade simulation (Maven Resolver) & binary compatibility + source usage verification
        ScaConfig effectiveConfig = Objects.equals(sourceRoot, config.projectSourceRoot())
                ? config
                : new ScaConfig(
                        config.repositories(),
                        config.simulationEnabled(),
                        config.compatibilityCheckEnabled(),
                        config.excludedGroupIdPrefixes(),
                        config.cacheEnabled(),
                        config.cacheDirectory(),
                        config.cacheTtl(),
                        config.localMavenRepository(),
                        config.osvApiUrl(),
                        config.httpTimeout(),
                        config.maxCandidateVersionsToSimulate(),
                        sourceRoot
                );
        UpgradeAdvisor advisor = new UpgradeAdvisor(
                effectiveConfig,
                artifactResolver,
                compatibilityChecker,
                vulnerabilityScanner::checkCandidates,
                sourceUsageScanner
        );
        List<UpgradeRecommendation> recommendations = advisor.recommend(enrichedFindings);
        log.info("Generated {} verified upgrade recommendation(s)", recommendations.size());

        String sbomJson = CycloneDxSbomSerializer.toJson(parsed);

        return new ScaReport(
                analyzedAt,
                parsed.projectName(),
                parsed.projectVersion(),
                parsed.components().size(),
                scanResult.scannedComponents(),
                scanResult.excludedComponents(),
                enrichedFindings,
                recommendations,
                sbomJson
        );
    }

    private List<VulnerabilityFinding> enrichFindingsWithLibraryUsages(
            List<VulnerabilityFinding> findings,
            Path sourceRoot,
            SourceUsageScanner scanner
    ) {
        if (sourceRoot == null || findings.isEmpty()) {
            return findings;
        }
        Map<String, List<SourceUsage>> usagesByGav = new HashMap<>();
        List<VulnerabilityFinding> enriched = new ArrayList<>(findings.size());

        for (VulnerabilityFinding finding : findings) {
            ComponentCoordinate component = finding.affectedComponent();
            List<SourceUsage> usages = usagesByGav.computeIfAbsent(component.gav(), gav -> {
                Optional<Path> jarOpt = artifactResolver.resolveJar(component);
                return jarOpt.map(scanner::findLibraryUsages).orElse(List.of());
            });
            enriched.add(usages.isEmpty() ? finding : finding.withSourceUsages(usages));
        }
        return List.copyOf(enriched);
    }

    /**
     * Fluent builder for configuring and creating a {@link ScaAnalyzer} instance.
     */
    public static final class Builder {
        private final List<RepositoryConfig> repositories = new ArrayList<>();
        private boolean simulationEnabled = true;
        private boolean compatibilityCheckEnabled = true;
        private final Set<String> excludedGroupIdPrefixes = new LinkedHashSet<>();
        private boolean cacheEnabled = true;
        private Path cacheDirectory = ScaConfig.defaultCacheDirectory();
        private Duration cacheTtl = ScaConfig.DEFAULT_CACHE_TTL;
        private Path localMavenRepository = ScaConfig.defaultLocalMavenRepository();
        private String osvApiUrl = ScaConfig.DEFAULT_OSV_BATCH_URL;
        private Duration httpTimeout = ScaConfig.DEFAULT_HTTP_TIMEOUT;
        private int maxCandidateVersionsToSimulate = ScaConfig.DEFAULT_MAX_CANDIDATE_VERSIONS;
        private Path projectSourceRoot;
        private VulnerabilityProvider customVulnerabilityProvider;
        private VulnerabilityCache customVulnerabilityCache;
        private ArtifactResolver customArtifactResolver;
        private BinaryCompatibilityChecker customCompatibilityChecker;

        private Builder() {
            this.repositories.add(RepositoryConfig.mavenCentral());
        }

        public Builder addRepository(String url) {
            String generatedId = "repo-" + repositories.size();
            return addRepository(RepositoryConfig.of(generatedId, url));
        }

        public Builder addRepository(String id, String url) {
            return addRepository(RepositoryConfig.of(id, url));
        }

        public Builder addRepository(RepositoryConfig repository) {
            Objects.requireNonNull(repository, "repository must not be null");
            this.repositories.add(repository);
            return this;
        }

        public Builder repositories(List<RepositoryConfig> repositories) {
            Objects.requireNonNull(repositories, "repositories must not be null");
            if (repositories.isEmpty()) {
                throw new IllegalArgumentException("repositories must not be empty");
            }
            this.repositories.clear();
            this.repositories.addAll(repositories);
            return this;
        }

        public Builder simulationEnabled(boolean enabled) {
            this.simulationEnabled = enabled;
            return this;
        }

        public Builder compatibilityCheckEnabled(boolean enabled) {
            this.compatibilityCheckEnabled = enabled;
            return this;
        }

        public Builder excludeGroupIdPrefix(String groupIdPrefix) {
            Objects.requireNonNull(groupIdPrefix, "groupIdPrefix must not be null");
            String trimmed = groupIdPrefix.trim();
            if (!trimmed.isEmpty()) {
                this.excludedGroupIdPrefixes.add(trimmed);
            }
            return this;
        }

        public Builder excludeGroupIdPrefixes(Collection<String> groupIdPrefixes) {
            Objects.requireNonNull(groupIdPrefixes, "groupIdPrefixes must not be null");
            for (String prefix : groupIdPrefixes) {
                excludeGroupIdPrefix(prefix);
            }
            return this;
        }

        public Builder cacheEnabled(boolean enabled) {
            this.cacheEnabled = enabled;
            return this;
        }

        public Builder cacheDirectory(Path cacheDirectory) {
            this.cacheDirectory = Objects.requireNonNull(cacheDirectory, "cacheDirectory must not be null");
            return this;
        }

        public Builder cacheTtl(Duration cacheTtl) {
            this.cacheTtl = Objects.requireNonNull(cacheTtl, "cacheTtl must not be null");
            return this;
        }

        public Builder localMavenRepository(Path localMavenRepository) {
            this.localMavenRepository = Objects.requireNonNull(
                    localMavenRepository,
                    "localMavenRepository must not be null"
            );
            return this;
        }

        public Builder osvApiUrl(String osvApiUrl) {
            this.osvApiUrl = Objects.requireNonNull(osvApiUrl, "osvApiUrl must not be null");
            return this;
        }

        public Builder httpTimeout(Duration httpTimeout) {
            this.httpTimeout = Objects.requireNonNull(httpTimeout, "httpTimeout must not be null");
            return this;
        }

        public Builder maxCandidateVersionsToSimulate(int maxCandidateVersionsToSimulate) {
            this.maxCandidateVersionsToSimulate = maxCandidateVersionsToSimulate;
            return this;
        }

        public Builder projectSourceRoot(Path projectSourceRoot) {
            this.projectSourceRoot = projectSourceRoot;
            return this;
        }

        Builder vulnerabilityProvider(VulnerabilityProvider provider) {
            this.customVulnerabilityProvider = provider;
            return this;
        }

        Builder vulnerabilityCache(VulnerabilityCache cache) {
            this.customVulnerabilityCache = cache;
            return this;
        }

        Builder artifactResolver(ArtifactResolver resolver) {
            this.customArtifactResolver = resolver;
            return this;
        }

        Builder compatibilityChecker(BinaryCompatibilityChecker checker) {
            this.customCompatibilityChecker = checker;
            return this;
        }

        public ScaAnalyzer build() {
            ScaConfig config = new ScaConfig(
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
                    projectSourceRoot
            );
            return new ScaAnalyzer(
                    config,
                    customVulnerabilityProvider,
                    customVulnerabilityCache,
                    customArtifactResolver,
                    customCompatibilityChecker
            );
        }
    }
}
