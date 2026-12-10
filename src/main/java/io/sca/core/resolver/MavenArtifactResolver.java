package io.sca.core.resolver;

import io.sca.core.RepositoryConfig;
import io.sca.core.ScaConfig;
import io.sca.core.model.ComponentCoordinate;
import org.apache.maven.repository.internal.MavenRepositorySystemUtils;
import org.eclipse.aether.DefaultRepositorySystemSession;
import org.eclipse.aether.RepositorySystem;
import org.eclipse.aether.RepositorySystemSession;
import org.eclipse.aether.artifact.Artifact;
import org.eclipse.aether.artifact.DefaultArtifact;
import org.eclipse.aether.collection.CollectRequest;
import org.eclipse.aether.collection.CollectResult;
import org.eclipse.aether.collection.DependencyCollectionException;
import org.eclipse.aether.graph.Dependency;
import org.eclipse.aether.graph.DependencyNode;
import org.eclipse.aether.repository.Authentication;
import org.eclipse.aether.repository.LocalRepository;
import org.eclipse.aether.repository.RemoteRepository;
import org.eclipse.aether.resolution.ArtifactRequest;
import org.eclipse.aether.resolution.ArtifactResolutionException;
import org.eclipse.aether.resolution.ArtifactResult;
import org.eclipse.aether.resolution.VersionRangeRequest;
import org.eclipse.aether.resolution.VersionRangeResolutionException;
import org.eclipse.aether.resolution.VersionRangeResult;
import org.eclipse.aether.supplier.RepositorySystemSupplier;
import org.eclipse.aether.util.artifact.JavaScopes;
import org.eclipse.aether.util.repository.AuthenticationBuilder;
import org.eclipse.aether.version.Version;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Maven Resolver (Aether) implementation of {@link ArtifactResolver} for querying remote
 * {@code maven-metadata.xml} versions, simulating transitive dependency graphs in memory,
 * and downloading JAR artifacts for bytecode compatibility analysis.
 */
public final class MavenArtifactResolver implements ArtifactResolver {

    private static final Logger log = LoggerFactory.getLogger(MavenArtifactResolver.class);

    private final RepositorySystem repositorySystem;
    private final List<RemoteRepository> remoteRepositories;
    private final Path localRepositoryPath;
    private final int timeoutMillis;

    private final Map<String, List<String>> versionCache = new ConcurrentHashMap<>();
    private final Map<String, Map<String, String>> transitiveGraphCache = new ConcurrentHashMap<>();

    public MavenArtifactResolver(ScaConfig config) {
        Objects.requireNonNull(config, "config must not be null");
        this.repositorySystem = new RepositorySystemSupplier().get();
        this.remoteRepositories = buildRemoteRepositories(config.repositories());
        this.localRepositoryPath = config.localMavenRepository();
        this.timeoutMillis = (int) Math.min(Integer.MAX_VALUE, config.httpTimeout().toMillis());
    }

    @Override
    public List<String> listAvailableVersions(String groupId, String artifactId, String currentVersion) {
        String cacheKey = groupId + ":" + artifactId + ":" + currentVersion;
        return versionCache.computeIfAbsent(cacheKey, k -> fetchAvailableVersions(groupId, artifactId, currentVersion));
    }

    private List<String> fetchAvailableVersions(String groupId, String artifactId, String currentVersion) {
        RepositorySystemSession session = newSession();
        Artifact rangeArtifact = new DefaultArtifact(groupId, artifactId, "jar", "(" + currentVersion + ",)");
        VersionRangeRequest request = new VersionRangeRequest(rangeArtifact, remoteRepositories, null);

        try {
            VersionRangeResult result = repositorySystem.resolveVersionRange(session, request);
            List<String> rawVersions = new ArrayList<>();
            for (Version version : result.getVersions()) {
                rawVersions.add(version.toString());
            }
            List<String> filtered = VersionUtils.filterUpgradeCandidates(currentVersion, rawVersions);
            log.debug("Found {} candidate upgrade versions for {} above {}",
                    filtered.size(), groupId + ":" + artifactId, currentVersion);
            return filtered;
        } catch (VersionRangeResolutionException e) {
            log.warn("Failed to resolve remote versions for {}:{}: {}", groupId, artifactId, e.getMessage());
            return List.of();
        }
    }

    @Override
    public Map<String, String> resolveTransitiveDependencies(ComponentCoordinate rootArtifact) {
        Objects.requireNonNull(rootArtifact, "rootArtifact must not be null");
        return transitiveGraphCache.computeIfAbsent(rootArtifact.gav(), k -> collectTransitiveGraph(rootArtifact));
    }

    private Map<String, String> collectTransitiveGraph(ComponentCoordinate rootArtifact) {
        RepositorySystemSession session = newSession();
        Artifact aetherArtifact = new DefaultArtifact(
                rootArtifact.groupId(),
                rootArtifact.artifactId(),
                "jar",
                rootArtifact.version()
        );
        CollectRequest collectRequest = new CollectRequest();
        collectRequest.setRoot(new Dependency(aetherArtifact, JavaScopes.COMPILE));
        collectRequest.setRepositories(remoteRepositories);

        try {
            CollectResult collectResult = repositorySystem.collectDependencies(session, collectRequest);
            DependencyNode rootNode = collectResult.getRoot();
            if (rootNode == null) {
                return Map.of();
            }

            Map<String, String> resolvedByGa = new LinkedHashMap<>();
            Deque<DependencyNode> queue = new ArrayDeque<>();
            Set<DependencyNode> visited = new HashSet<>();
            queue.add(rootNode);
            visited.add(rootNode);

            // BFS ensures Maven's nearest-definition wins semantics
            while (!queue.isEmpty()) {
                DependencyNode node = queue.poll();
                Artifact artifact = node.getArtifact();
                if (artifact != null) {
                    String ga = artifact.getGroupId() + ":" + artifact.getArtifactId();
                    resolvedByGa.putIfAbsent(ga, artifact.getVersion());
                }
                for (DependencyNode child : node.getChildren()) {
                    if (child.getDependency() != null && child.getDependency().isOptional()) {
                        continue;
                    }
                    if (visited.add(child)) {
                        queue.add(child);
                    }
                }
            }

            return Map.copyOf(resolvedByGa);
        } catch (DependencyCollectionException e) {
            log.warn("Failed to simulate transitive dependencies for {}: {}", rootArtifact.gav(), e.getMessage());
            return Map.of();
        }
    }

    @Override
    public Optional<Path> resolveJar(ComponentCoordinate artifact) {
        Objects.requireNonNull(artifact, "artifact must not be null");
        RepositorySystemSession session = newSession();
        Artifact aetherArtifact = new DefaultArtifact(
                artifact.groupId(),
                artifact.artifactId(),
                "jar",
                artifact.version()
        );
        ArtifactRequest request = new ArtifactRequest(aetherArtifact, remoteRepositories, null);

        try {
            ArtifactResult result = repositorySystem.resolveArtifact(session, request);
            if (result.isResolved() && result.getArtifact().getFile() != null) {
                Path jarPath = result.getArtifact().getFile().toPath();
                if (Files.isRegularFile(jarPath)) {
                    return Optional.of(jarPath);
                }
            }
            return Optional.empty();
        } catch (ArtifactResolutionException e) {
            log.warn("Failed to download JAR artifact {}: {}", artifact.gav(), e.getMessage());
            return Optional.empty();
        }
    }

    private RepositorySystemSession newSession() {
        DefaultRepositorySystemSession session = MavenRepositorySystemUtils.newSession();
        LocalRepository localRepo = new LocalRepository(localRepositoryPath.toFile());
        session.setLocalRepositoryManager(repositorySystem.newLocalRepositoryManager(session, localRepo));
        session.setConfigProperty("aether.connector.connectTimeout", timeoutMillis);
        session.setConfigProperty("aether.connector.requestTimeout", timeoutMillis);
        return session;
    }

    private static List<RemoteRepository> buildRemoteRepositories(List<RepositoryConfig> configs) {
        List<RemoteRepository> repos = new ArrayList<>(configs.size());
        for (RepositoryConfig cfg : configs) {
            RemoteRepository.Builder builder = new RemoteRepository.Builder(cfg.id(), "default", cfg.url());
            if (cfg.hasAuthentication()) {
                Authentication auth = new AuthenticationBuilder()
                        .addUsername(cfg.username())
                        .addPassword(cfg.password())
                        .build();
                builder.setAuthentication(auth);
            }
            repos.add(builder.build());
        }
        return List.copyOf(repos);
    }
}
