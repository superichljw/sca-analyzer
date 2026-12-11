package io.sca.core.sbom;

import io.sca.core.model.ComponentCoordinate;
import io.sca.core.model.DependencyType;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * In-memory directed dependency graph built from a CycloneDX SBOM.
 * Supports reverse traversal from any transitive component {@code B} back to the
 * project's direct root dependencies ({@code A}).
 */
public final class DependencyGraph {

    private final String rootRef;
    private final Map<String, ComponentCoordinate> componentsByRef;
    private final Map<String, Set<String>> refsByGav;
    private final Map<String, Set<String>> forwardEdges;
    private final Map<String, Set<String>> reverseEdges;
    private final Set<String> directDependencyRefs;

    private DependencyGraph(
            String rootRef,
            Map<String, ComponentCoordinate> componentsByRef,
            Map<String, Set<String>> forwardEdges,
            Map<String, Set<String>> reverseEdges
    ) {
        this.rootRef = rootRef;
        this.componentsByRef = Collections.unmodifiableMap(new LinkedHashMap<>(componentsByRef));

        Map<String, Set<String>> gavIndex = new HashMap<>();
        for (Map.Entry<String, ComponentCoordinate> entry : componentsByRef.entrySet()) {
            gavIndex.computeIfAbsent(entry.getValue().gav(), k -> new LinkedHashSet<>())
                    .add(entry.getKey());
        }
        this.refsByGav = gavIndex;
        this.forwardEdges = copyAdjacency(forwardEdges);
        this.reverseEdges = copyAdjacency(reverseEdges);
        this.directDependencyRefs = Collections.unmodifiableSet(computeDirectDependencies());
    }

    public static Builder builder() {
        return new Builder();
    }

    public Optional<String> rootRef() {
        return Optional.ofNullable(rootRef);
    }

    public boolean hasEdges() {
        return !forwardEdges.isEmpty();
    }

    /**
     * Returns an unmodifiable view of all directed dependency edges ({@code parentRef -> childRefs}).
     */
    public Map<String, Set<String>> forwardEdges() {
        return forwardEdges;
    }

    /**
     * Returns an unmodifiable view of registered component coordinates keyed by BOM ref.
     */
    public Map<String, ComponentCoordinate> componentsByRef() {
        return componentsByRef;
    }

    public List<ComponentCoordinate> directDependencies() {
        List<ComponentCoordinate> result = new ArrayList<>();
        for (String ref : directDependencyRefs) {
            ComponentCoordinate coord = componentsByRef.get(ref);
            if (coord != null) {
                result.add(coord);
            }
        }
        return List.copyOf(result);
    }

    /**
     * Classifies whether the given component is a direct dependency, transitive dependency, or unknown.
     */
    public DependencyType classify(ComponentCoordinate component) {
        Objects.requireNonNull(component, "component must not be null");
        if (!hasEdges()) {
            return DependencyType.UNKNOWN;
        }

        Set<String> refs = resolveRefs(component);
        if (refs.isEmpty()) {
            return DependencyType.UNKNOWN;
        }
        for (String ref : refs) {
            if (directDependencyRefs.contains(ref)) {
                return DependencyType.DIRECT;
            }
        }
        for (String ref : refs) {
            if (!reverseEdges.getOrDefault(ref, Set.of()).isEmpty()) {
                return DependencyType.TRANSITIVE;
            }
        }
        return DependencyType.UNKNOWN;
    }

    /**
     * Reverse-traces the dependency graph from a transitive component {@code B} to all
     * direct root dependencies ({@code A}) that introduce it.
     *
     * <p>If {@code component} itself is a direct dependency (or graph data is absent), returns an empty list.</p>
     */
    public List<ComponentCoordinate> findRootParents(ComponentCoordinate component) {
        Objects.requireNonNull(component, "component must not be null");
        if (!hasEdges()) {
            return List.of();
        }

        Set<String> startRefs = resolveRefs(component);
        if (startRefs.isEmpty()) {
            return List.of();
        }
        for (String startRef : startRefs) {
            if (directDependencyRefs.contains(startRef)) {
                return List.of();
            }
        }

        Set<String> visited = new HashSet<>(startRefs);
        Deque<String> queue = new ArrayDeque<>(startRefs);
        Map<String, ComponentCoordinate> rootParentsByGav = new LinkedHashMap<>();

        while (!queue.isEmpty()) {
            String current = queue.poll();
            Set<String> parents = reverseEdges.getOrDefault(current, Set.of());
            for (String parent : parents) {
                if (Objects.equals(parent, rootRef)) {
                    continue;
                }
                if (directDependencyRefs.contains(parent)) {
                    ComponentCoordinate parentCoord = componentsByRef.get(parent);
                    if (parentCoord != null) {
                        rootParentsByGav.putIfAbsent(parentCoord.gav(), parentCoord);
                    }
                    continue;
                }
                if (visited.add(parent)) {
                    queue.add(parent);
                }
            }
        }

        return List.copyOf(rootParentsByGav.values());
    }

    /**
     * Returns direct child components declared by the given parent component in the SBOM graph.
     */
    public List<ComponentCoordinate> childrenOf(ComponentCoordinate parent) {
        Objects.requireNonNull(parent, "parent must not be null");
        Map<String, ComponentCoordinate> children = new LinkedHashMap<>();
        for (String ref : resolveRefs(parent)) {
            for (String childRef : forwardEdges.getOrDefault(ref, Set.of())) {
                ComponentCoordinate coord = componentsByRef.get(childRef);
                if (coord != null) {
                    children.putIfAbsent(coord.gav(), coord);
                }
            }
        }
        return List.copyOf(children.values());
    }

    private Set<String> resolveRefs(ComponentCoordinate component) {
        Set<String> refs = new LinkedHashSet<>();
        if (componentsByRef.containsKey(component.purl())) {
            refs.add(component.purl());
        }
        refs.addAll(refsByGav.getOrDefault(component.gav(), Set.of()));
        return refs;
    }

    private Set<String> computeDirectDependencies() {
        Set<String> direct = new LinkedHashSet<>();
        if (rootRef != null && forwardEdges.containsKey(rootRef)) {
            for (String child : forwardEdges.get(rootRef)) {
                if (!Objects.equals(child, rootRef)) {
                    direct.add(child);
                }
            }
            return direct;
        }

        // Fallback when SBOM has no metadata.component root entry:
        // treat component nodes that appear in the graph with in-degree 0 as direct roots.
        Set<String> allGraphNodes = new LinkedHashSet<>();
        allGraphNodes.addAll(forwardEdges.keySet());
        allGraphNodes.addAll(reverseEdges.keySet());
        for (String node : allGraphNodes) {
            if (!Objects.equals(node, rootRef) && reverseEdges.getOrDefault(node, Set.of()).isEmpty()) {
                direct.add(node);
            }
        }
        return direct;
    }

    private static Map<String, Set<String>> copyAdjacency(Map<String, Set<String>> source) {
        Map<String, Set<String>> copy = new LinkedHashMap<>();
        for (Map.Entry<String, Set<String>> entry : source.entrySet()) {
            copy.put(entry.getKey(), Collections.unmodifiableSet(new LinkedHashSet<>(entry.getValue())));
        }
        return Collections.unmodifiableMap(copy);
    }

    public static final class Builder {
        private String rootRef;
        private final Map<String, ComponentCoordinate> componentsByRef = new LinkedHashMap<>();
        private final Map<String, Set<String>> forwardEdges = new LinkedHashMap<>();
        private final Map<String, Set<String>> reverseEdges = new LinkedHashMap<>();

        private Builder() {
        }

        public Builder rootRef(String rootRef) {
            this.rootRef = (rootRef == null || rootRef.isBlank()) ? null : rootRef.trim();
            return this;
        }

        public Builder registerComponent(String ref, ComponentCoordinate coordinate) {
            if (ref != null && !ref.isBlank() && coordinate != null) {
                componentsByRef.put(ref.trim(), coordinate);
            }
            return this;
        }

        public Builder addEdge(String parentRef, String childRef) {
            if (parentRef == null || parentRef.isBlank() || childRef == null || childRef.isBlank()) {
                return this;
            }
            String parent = parentRef.trim();
            String child = childRef.trim();
            if (parent.equals(child)) {
                return this;
            }
            forwardEdges.computeIfAbsent(parent, k -> new LinkedHashSet<>()).add(child);
            reverseEdges.computeIfAbsent(child, k -> new LinkedHashSet<>()).add(parent);
            return this;
        }

        public DependencyGraph build() {
            return new DependencyGraph(rootRef, componentsByRef, forwardEdges, reverseEdges);
        }
    }
}
