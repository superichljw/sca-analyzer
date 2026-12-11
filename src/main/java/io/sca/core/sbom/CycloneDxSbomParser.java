package io.sca.core.sbom;

import io.sca.core.ScaException;
import io.sca.core.model.ComponentCoordinate;
import org.cyclonedx.exception.ParseException;
import org.cyclonedx.model.Bom;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.Dependency;
import org.cyclonedx.model.Metadata;
import org.cyclonedx.parsers.JsonParser;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * Parses CycloneDX JSON SBOM documents using {@code cyclonedx-core-java}, extracting
 * Maven component coordinates/PURLs and building an in-memory {@link DependencyGraph}.
 */
public final class CycloneDxSbomParser {

    private static final Logger log = LoggerFactory.getLogger(CycloneDxSbomParser.class);

    public SbomParseResult parse(Path sbomPath) {
        Objects.requireNonNull(sbomPath, "sbomPath must not be null");
        try (InputStream inputStream = Files.newInputStream(sbomPath)) {
            return parse(inputStream);
        } catch (IOException e) {
            throw new ScaException("Failed to read CycloneDX SBOM file: " + sbomPath, e);
        }
    }

    public SbomParseResult parse(InputStream inputStream) {
        Objects.requireNonNull(inputStream, "inputStream must not be null");
        try {
            byte[] bytes = inputStream.readAllBytes();
            String rawJson = new String(bytes, StandardCharsets.UTF_8);
            JsonParser parser = new JsonParser();
            Bom bom = parser.parse(bytes);
            if (bom == null) {
                throw new ScaException("Parsed CycloneDX BOM is empty");
            }
            return toParseResult(bom, rawJson);
        } catch (IOException e) {
            throw new ScaException("Failed to read CycloneDX SBOM input stream", e);
        } catch (ParseException e) {
            throw new ScaException("Failed to parse CycloneDX JSON SBOM: " + e.getMessage(), e);
        }
    }

    private SbomParseResult toParseResult(Bom bom, String rawJson) {
        DependencyGraph.Builder graphBuilder = DependencyGraph.builder();
        String projectName = null;
        String projectVersion = null;
        ComponentCoordinate rootComponent = null;

        Metadata metadata = bom.getMetadata();
        if (metadata != null && metadata.getComponent() != null) {
            Component root = metadata.getComponent();
            projectName = root.getName();
            projectVersion = root.getVersion();
            rootComponent = extractMavenCoordinate(root).orElse(null);

            String rootRef = resolveBomRef(root, rootComponent);
            if (rootRef != null) {
                graphBuilder.rootRef(rootRef);
                if (rootComponent != null) {
                    graphBuilder.registerComponent(rootRef, rootComponent);
                }
            }
        }

        Map<String, ComponentCoordinate> uniqueByGav = new LinkedHashMap<>();
        if (bom.getComponents() != null) {
            collectComponents(bom.getComponents(), uniqueByGav, graphBuilder);
        }

        if (bom.getDependencies() != null) {
            for (Dependency dependency : bom.getDependencies()) {
                if (dependency == null || dependency.getRef() == null || dependency.getRef().isBlank()) {
                    continue;
                }
                String parentRef = dependency.getRef();
                if (dependency.getDependencies() != null) {
                    for (Dependency child : dependency.getDependencies()) {
                        if (child != null && child.getRef() != null && !child.getRef().isBlank()) {
                            graphBuilder.addEdge(parentRef, child.getRef());
                        }
                    }
                }
            }
        }

        return new SbomParseResult(
                projectName,
                projectVersion,
                rootComponent,
                List.copyOf(uniqueByGav.values()),
                graphBuilder.build(),
                rawJson
        );
    }

    private void collectComponents(
            List<Component> components,
            Map<String, ComponentCoordinate> uniqueByGav,
            DependencyGraph.Builder graphBuilder
    ) {
        for (Component component : components) {
            if (component == null) {
                continue;
            }
            Optional<ComponentCoordinate> coordOpt = extractMavenCoordinate(component);
            if (coordOpt.isPresent()) {
                ComponentCoordinate coord = coordOpt.get();
                uniqueByGav.putIfAbsent(coord.gav(), coord);

                String bomRef = resolveBomRef(component, coord);
                if (bomRef != null) {
                    graphBuilder.registerComponent(bomRef, coord);
                }
                if (component.getPurl() != null && !component.getPurl().isBlank()) {
                    graphBuilder.registerComponent(component.getPurl(), coord);
                }
            } else {
                log.debug("Skipping non-Maven or incomplete SBOM component: name={}, purl={}",
                        component.getName(), component.getPurl());
            }

            if (component.getComponents() != null && !component.getComponents().isEmpty()) {
                collectComponents(component.getComponents(), uniqueByGav, graphBuilder);
            }
        }
    }

    private Optional<ComponentCoordinate> extractMavenCoordinate(Component component) {
        String purl = component.getPurl();
        if (purl != null && !purl.isBlank()) {
            if (!purl.trim().startsWith("pkg:maven/")) {
                return Optional.empty();
            }
            try {
                return Optional.of(ComponentCoordinate.fromPurl(purl));
            } catch (IllegalArgumentException e) {
                log.warn("Invalid Maven PURL '{}': {}", purl, e.getMessage());
            }
        }

        String group = component.getGroup();
        String name = component.getName();
        String version = component.getVersion();
        if (isNonBlank(group) && isNonBlank(name) && isNonBlank(version)) {
            return Optional.of(ComponentCoordinate.of(group.trim(), name.trim(), version.trim()));
        }
        return Optional.empty();
    }

    private String resolveBomRef(Component component, ComponentCoordinate coordinate) {
        if (isNonBlank(component.getBomRef())) {
            return component.getBomRef().trim();
        }
        if (isNonBlank(component.getPurl())) {
            return component.getPurl().trim();
        }
        if (coordinate != null) {
            return coordinate.purl();
        }
        return null;
    }

    private static boolean isNonBlank(String value) {
        return value != null && !value.isBlank();
    }
}
