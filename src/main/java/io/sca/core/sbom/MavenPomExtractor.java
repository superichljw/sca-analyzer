package io.sca.core.sbom;

import io.sca.core.RepositoryConfig;
import io.sca.core.ScaConfig;
import io.sca.core.ScaException;
import io.sca.core.model.ComponentCoordinate;
import org.apache.maven.model.DependencyManagement;
import org.apache.maven.model.Exclusion;
import org.apache.maven.model.Model;
import org.apache.maven.model.Parent;
import org.apache.maven.model.Repository;
import org.apache.maven.model.building.DefaultModelBuilderFactory;
import org.apache.maven.model.building.DefaultModelBuildingRequest;
import org.apache.maven.model.building.FileModelSource;
import org.apache.maven.model.building.ModelBuilder;
import org.apache.maven.model.building.ModelBuildingException;
import org.apache.maven.model.building.ModelBuildingRequest;
import org.apache.maven.model.building.ModelBuildingResult;
import org.apache.maven.model.building.ModelSource;
import org.apache.maven.model.resolution.ModelResolver;
import org.apache.maven.model.resolution.UnresolvableModelException;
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
import org.eclipse.aether.supplier.RepositorySystemSupplier;
import org.eclipse.aether.util.artifact.JavaScopes;
import org.eclipse.aether.util.repository.AuthenticationBuilder;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Deque;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Extracts a full transitive dependency graph directly from a Maven {@code pom.xml} file
 * using Maven's {@link ModelBuilder} (resolving parent POMs, properties, and BOM imports)
 * and Maven Resolver (Aether) {@link RepositorySystem#collectDependencies}.
 *
 * <p>Dependencies with {@code test} or {@code system} scope (such as local {@code systemPath}
 * JARs) are safely skipped so standalone CLI analysis never fails on local-only JARs.</p>
 */
public final class MavenPomExtractor {

    private static final Logger log = LoggerFactory.getLogger(MavenPomExtractor.class);

    private final ScaConfig config;
    private final RepositorySystem repositorySystem;

    public MavenPomExtractor(ScaConfig config) {
        this.config = Objects.requireNonNull(config, "config must not be null");
        this.repositorySystem = new RepositorySystemSupplier().get();
    }

    public SbomParseResult extract(Path pomPath) {
        Objects.requireNonNull(pomPath, "pomPath must not be null");
        if (!Files.isRegularFile(pomPath)) {
            throw new ScaException("POM file does not exist: " + pomPath);
        }

        List<RemoteRepository> remoteRepos = new ArrayList<>(buildRemoteRepositories(config.repositories()));
        RepositorySystemSession session = newSession();

        Model effectiveModel = buildEffectiveModel(pomPath, session, remoteRepos);

        // Append any custom <repositories> declared in the effective POM
        if (effectiveModel.getRepositories() != null) {
            for (Repository repo : effectiveModel.getRepositories()) {
                addRemoteRepositoryIfAbsent(remoteRepos, repo.getId(), repo.getUrl());
            }
        }

        String groupId = effectiveModel.getGroupId() != null ? effectiveModel.getGroupId() : "";
        String artifactId = effectiveModel.getArtifactId() != null ? effectiveModel.getArtifactId() : "maven-project";
        String version = effectiveModel.getVersion() != null ? effectiveModel.getVersion() : "";

        ComponentCoordinate rootCoord = toCoordinate(groupId, artifactId, version);
        String rootRef = rootCoord != null ? rootCoord.purl() : "project:" + artifactId + ":" + version;

        List<Dependency> directDeps = convertDependencies(effectiveModel.getDependencies(), true);
        List<Dependency> managedDeps = extractManagedDependencies(effectiveModel.getDependencyManagement());

        CollectRequest collectRequest = new CollectRequest();
        collectRequest.setDependencies(directDeps);
        collectRequest.setManagedDependencies(managedDeps);
        collectRequest.setRepositories(remoteRepos);

        DependencyGraph.Builder graphBuilder = DependencyGraph.builder().rootRef(rootRef);
        if (rootCoord != null) {
            graphBuilder.registerComponent(rootRef, rootCoord);
        }
        Map<String, ComponentCoordinate> componentsByGav = new LinkedHashMap<>();

        if (!directDeps.isEmpty()) {
            try {
                CollectResult collectResult = repositorySystem.collectDependencies(session, collectRequest);
                DependencyNode rootNode = collectResult.getRoot();
                if (rootNode != null) {
                    traverseCollectedGraph(rootNode, rootRef, graphBuilder, componentsByGav);
                }
            } catch (DependencyCollectionException e) {
                log.warn("Partial/failed transitive collection for {}: {} — falling back to collected partial graph/direct dependencies.",
                        pomPath.getFileName(), e.getMessage());
                if (e.getResult() != null && e.getResult().getRoot() != null) {
                    traverseCollectedGraph(e.getResult().getRoot(), rootRef, graphBuilder, componentsByGav);
                } else {
                    registerDirectFallback(directDeps, rootRef, graphBuilder, componentsByGav);
                }
            }
        }

        log.info("Extracted {} Maven component(s) from POM {}", componentsByGav.size(), pomPath.getFileName());
        return new SbomParseResult(
                artifactId,
                version,
                rootCoord,
                List.copyOf(componentsByGav.values()),
                graphBuilder.build()
        );
    }

    private Model buildEffectiveModel(Path pomPath, RepositorySystemSession session, List<RemoteRepository> remoteRepos) {
        ModelBuilder modelBuilder = new DefaultModelBuilderFactory().newInstance();
        DefaultModelBuildingRequest request = new DefaultModelBuildingRequest();
        request.setPomFile(pomPath.toFile());
        request.setValidationLevel(ModelBuildingRequest.VALIDATION_LEVEL_MINIMAL);
        request.setProcessPlugins(false);
        request.setTwoPhaseBuilding(false);
        request.setSystemProperties(System.getProperties());
        request.setModelResolver(new AetherModelResolver(repositorySystem, session, remoteRepos));

        try {
            ModelBuildingResult result = modelBuilder.build(request);
            return result.getEffectiveModel();
        } catch (ModelBuildingException e) {
            throw new ScaException("Failed to build effective Maven model from " + pomPath + ": " + e.getMessage(), e);
        }
    }

    private void traverseCollectedGraph(
            DependencyNode rootNode,
            String rootRef,
            DependencyGraph.Builder graphBuilder,
            Map<String, ComponentCoordinate> componentsByGav
    ) {
        Deque<DependencyNode> queue = new ArrayDeque<>();
        Set<DependencyNode> visited = new HashSet<>();
        queue.add(rootNode);
        visited.add(rootNode);

        while (!queue.isEmpty()) {
            DependencyNode current = queue.poll();
            String currentRef = refFor(current, rootNode, rootRef);

            for (DependencyNode child : current.getChildren()) {
                Dependency dep = child.getDependency();
                if (dep != null) {
                    if (dep.isOptional() && current != rootNode) {
                        continue;
                    }
                    String scope = dep.getScope();
                    if (JavaScopes.TEST.equalsIgnoreCase(scope) || JavaScopes.SYSTEM.equalsIgnoreCase(scope)) {
                        continue;
                    }
                }
                ComponentCoordinate childCoord = toCoordinate(child.getArtifact());
                if (childCoord == null) {
                    continue;
                }
                String childRef = childCoord.purl();
                componentsByGav.putIfAbsent(childCoord.gav(), childCoord);
                graphBuilder.registerComponent(childRef, childCoord);

                if (currentRef != null && !currentRef.equals(childRef)) {
                    graphBuilder.addEdge(currentRef, childRef);
                }
                if (visited.add(child)) {
                    queue.add(child);
                }
            }
        }
    }

    private void registerDirectFallback(
            List<Dependency> directDeps,
            String rootRef,
            DependencyGraph.Builder graphBuilder,
            Map<String, ComponentCoordinate> componentsByGav
    ) {
        for (Dependency dep : directDeps) {
            ComponentCoordinate coord = toCoordinate(dep.getArtifact());
            if (coord == null) {
                continue;
            }
            componentsByGav.putIfAbsent(coord.gav(), coord);
            graphBuilder.registerComponent(coord.purl(), coord);
            graphBuilder.addEdge(rootRef, coord.purl());
        }
    }

    private List<Dependency> extractManagedDependencies(DependencyManagement management) {
        if (management == null || management.getDependencies() == null) {
            return List.of();
        }
        return convertDependencies(management.getDependencies(), false);
    }

    private List<Dependency> convertDependencies(
            List<org.apache.maven.model.Dependency> modelDeps,
            boolean filterNonRuntimeScopes
    ) {
        if (modelDeps == null || modelDeps.isEmpty()) {
            return List.of();
        }
        List<Dependency> result = new ArrayList<>();
        for (org.apache.maven.model.Dependency d : modelDeps) {
            if (d == null) {
                continue;
            }
            String scope = d.getScope() != null && !d.getScope().isBlank() ? d.getScope() : JavaScopes.COMPILE;
            if (filterNonRuntimeScopes
                    && (JavaScopes.TEST.equalsIgnoreCase(scope)
                    || JavaScopes.SYSTEM.equalsIgnoreCase(scope)
                    || "import".equalsIgnoreCase(scope))) {
                continue;
            }
            if (isBlankOrUnresolved(d.getGroupId())
                    || isBlankOrUnresolved(d.getArtifactId())
                    || isBlankOrUnresolved(d.getVersion())) {
                log.debug("Skipping dependency with unresolved coordinates: {}:{}:{}",
                        d.getGroupId(), d.getArtifactId(), d.getVersion());
                continue;
            }
            String type = d.getType() != null && !d.getType().isBlank() ? d.getType() : "jar";
            String classifier = d.getClassifier() != null ? d.getClassifier() : "";
            Artifact artifact = new DefaultArtifact(d.getGroupId(), d.getArtifactId(), classifier, type, d.getVersion());

            Collection<org.eclipse.aether.graph.Exclusion> exclusions = new ArrayList<>();
            if (d.getExclusions() != null) {
                for (Exclusion ex : d.getExclusions()) {
                    exclusions.add(new org.eclipse.aether.graph.Exclusion(
                            ex.getGroupId(), ex.getArtifactId(), "*", "*"
                    ));
                }
            }
            result.add(new Dependency(artifact, scope, d.isOptional(), exclusions));
        }
        return result;
    }

    private static boolean isBlankOrUnresolved(String value) {
        return value == null || value.isBlank() || value.contains("${");
    }

    private static String refFor(DependencyNode node, DependencyNode rootNode, String rootRef) {
        if (node == rootNode) {
            return rootRef;
        }
        ComponentCoordinate coord = toCoordinate(node.getArtifact());
        return coord != null ? coord.purl() : null;
    }

    private static ComponentCoordinate toCoordinate(Artifact artifact) {
        if (artifact == null) {
            return null;
        }
        return toCoordinate(artifact.getGroupId(), artifact.getArtifactId(), artifact.getVersion());
    }

    private static ComponentCoordinate toCoordinate(String groupId, String artifactId, String version) {
        if (isBlankOrUnresolved(groupId) || isBlankOrUnresolved(artifactId) || isBlankOrUnresolved(version)) {
            return null;
        }
        return ComponentCoordinate.of(groupId, artifactId, version);
    }

    private RepositorySystemSession newSession() {
        DefaultRepositorySystemSession session = MavenRepositorySystemUtils.newSession();
        LocalRepository localRepo = new LocalRepository(config.localMavenRepository().toFile());
        session.setLocalRepositoryManager(repositorySystem.newLocalRepositoryManager(session, localRepo));
        int timeoutMillis = (int) Math.min(Integer.MAX_VALUE, config.httpTimeout().toMillis());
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
        return repos;
    }

    private static void addRemoteRepositoryIfAbsent(List<RemoteRepository> repos, String id, String url) {
        if (url == null || url.isBlank()) {
            return;
        }
        for (RemoteRepository existing : repos) {
            if (url.equals(existing.getUrl())) {
                return;
            }
        }
        String effectiveId = (id != null && !id.isBlank()) ? id : "pom-repo-" + repos.size();
        repos.add(new RemoteRepository.Builder(effectiveId, "default", url).build());
    }

    /**
     * Lightweight {@link ModelResolver} backed by Aether so Maven's {@link ModelBuilder}
     * can resolve parent POMs and imported BOMs from local {@code ~/.m2} and configured remote repositories.
     */
    private static final class AetherModelResolver implements ModelResolver {

        private final RepositorySystem repositorySystem;
        private final RepositorySystemSession session;
        private final List<RemoteRepository> repositories;

        private AetherModelResolver(
                RepositorySystem repositorySystem,
                RepositorySystemSession session,
                List<RemoteRepository> repositories
        ) {
            this.repositorySystem = repositorySystem;
            this.session = session;
            this.repositories = new ArrayList<>(repositories);
        }

        @Override
        public ModelSource resolveModel(String groupId, String artifactId, String version)
                throws UnresolvableModelException {
            Artifact pomArtifact = new DefaultArtifact(groupId, artifactId, "", "pom", version);
            try {
                ArtifactResult result = repositorySystem.resolveArtifact(
                        session,
                        new ArtifactRequest(pomArtifact, repositories, null)
                );
                return new FileModelSource(result.getArtifact().getFile());
            } catch (ArtifactResolutionException e) {
                throw new UnresolvableModelException(e.getMessage(), groupId, artifactId, version, e);
            }
        }

        @Override
        public ModelSource resolveModel(Parent parent) throws UnresolvableModelException {
            return resolveModel(parent.getGroupId(), parent.getArtifactId(), parent.getVersion());
        }

        @Override
        public ModelSource resolveModel(org.apache.maven.model.Dependency dependency) throws UnresolvableModelException {
            return resolveModel(dependency.getGroupId(), dependency.getArtifactId(), dependency.getVersion());
        }

        @Override
        public void addRepository(Repository repository) {
            addRepository(repository, false);
        }

        @Override
        public void addRepository(Repository repository, boolean replace) {
            if (repository == null || repository.getUrl() == null || repository.getUrl().isBlank()) {
                return;
            }
            if (replace) {
                repositories.removeIf(r -> r.getId().equals(repository.getId()));
            }
            addRemoteRepositoryIfAbsent(repositories, repository.getId(), repository.getUrl());
        }

        @Override
        public ModelResolver newCopy() {
            return new AetherModelResolver(repositorySystem, session, repositories);
        }
    }
}
