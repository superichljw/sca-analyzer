package io.sca.core.vuln;

import io.sca.core.model.ComponentCoordinate;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Expands well-known Java bundled / repackaged / uber-JAR artifacts into the underlying
 * same-version Maven modules whose classes are packaged inside them.
 *
 * <p>Vulnerability advisories (GHSA / OSV) sometimes register a CVE only against an upstream
 * modular artifact (e.g. {@code org.apache.tomcat:tomcat-util} or {@code io.netty:netty-codec-http})
 * while omitting the repackaged bundle artifact ({@code org.apache.tomcat.embed:tomcat-embed-core}
 * or {@code io.netty:netty-all}) that contains the exact same bytecode at the exact same version.
 * Querying these aliases alongside the primary PURL eliminates false negatives without introducing
 * broad CPE-based false positives.</p>
 */
public final class BundledArtifactAliases {

    private record ModuleRef(String groupId, String artifactId) {
    }

    private static final Map<String, List<ModuleRef>> ALIAS_MAP = Map.ofEntries(
            // Apache Tomcat Embedded -> upstream Apache Tomcat modules released in lockstep
            Map.entry("org.apache.tomcat.embed:tomcat-embed-core", List.of(
                    new ModuleRef("org.apache.tomcat", "tomcat-catalina"),
                    new ModuleRef("org.apache.tomcat", "tomcat-coyote"),
                    new ModuleRef("org.apache.tomcat", "tomcat-util"),
                    new ModuleRef("org.apache.tomcat", "tomcat-util-scan"),
                    new ModuleRef("org.apache.tomcat", "tomcat-api"),
                    new ModuleRef("org.apache.tomcat", "tomcat-jni"),
                    new ModuleRef("org.apache.tomcat", "tomcat-jaspic-api"),
                    new ModuleRef("org.apache.tomcat", "tomcat-servlet-api")
            )),
            Map.entry("org.apache.tomcat.embed:tomcat-embed-websocket", List.of(
                    new ModuleRef("org.apache.tomcat", "tomcat-websocket"),
                    new ModuleRef("org.apache.tomcat", "tomcat-websocket-api")
            )),
            Map.entry("org.apache.tomcat.embed:tomcat-embed-el", List.of(
                    new ModuleRef("org.apache.tomcat", "tomcat-jasper-el"),
                    new ModuleRef("org.apache.tomcat", "tomcat-el-api")
            )),
            Map.entry("org.apache.tomcat.embed:tomcat-embed-jasper", List.of(
                    new ModuleRef("org.apache.tomcat", "tomcat-jasper"),
                    new ModuleRef("org.apache.tomcat", "tomcat-jsp-api")
            )),

            // Netty uber-JAR -> individual same-version Netty modules
            Map.entry("io.netty:netty-all", List.of(
                    new ModuleRef("io.netty", "netty-common"),
                    new ModuleRef("io.netty", "netty-buffer"),
                    new ModuleRef("io.netty", "netty-transport"),
                    new ModuleRef("io.netty", "netty-codec"),
                    new ModuleRef("io.netty", "netty-codec-http"),
                    new ModuleRef("io.netty", "netty-codec-http2"),
                    new ModuleRef("io.netty", "netty-codec-dns"),
                    new ModuleRef("io.netty", "netty-codec-smtp"),
                    new ModuleRef("io.netty", "netty-codec-socks"),
                    new ModuleRef("io.netty", "netty-codec-xml"),
                    new ModuleRef("io.netty", "netty-handler"),
                    new ModuleRef("io.netty", "netty-handler-proxy"),
                    new ModuleRef("io.netty", "netty-resolver"),
                    new ModuleRef("io.netty", "netty-resolver-dns")
            )),

            // Eclipse Jetty aggregate bundles -> individual same-version Jetty modules
            Map.entry("org.eclipse.jetty.aggregate:jetty-all", List.of(
                    new ModuleRef("org.eclipse.jetty", "jetty-server"),
                    new ModuleRef("org.eclipse.jetty", "jetty-http"),
                    new ModuleRef("org.eclipse.jetty", "jetty-io"),
                    new ModuleRef("org.eclipse.jetty", "jetty-util"),
                    new ModuleRef("org.eclipse.jetty", "jetty-servlet"),
                    new ModuleRef("org.eclipse.jetty", "jetty-security"),
                    new ModuleRef("org.eclipse.jetty", "jetty-webapp"),
                    new ModuleRef("org.eclipse.jetty", "jetty-client")
            )),
            Map.entry("org.eclipse.jetty.aggregate:jetty-all-server", List.of(
                    new ModuleRef("org.eclipse.jetty", "jetty-server"),
                    new ModuleRef("org.eclipse.jetty", "jetty-http"),
                    new ModuleRef("org.eclipse.jetty", "jetty-io"),
                    new ModuleRef("org.eclipse.jetty", "jetty-util"),
                    new ModuleRef("org.eclipse.jetty", "jetty-servlet"),
                    new ModuleRef("org.eclipse.jetty", "jetty-security")
            )),

            // Apache ActiveMQ uber-JAR -> individual same-version ActiveMQ modules
            Map.entry("org.apache.activemq:activemq-all", List.of(
                    new ModuleRef("org.apache.activemq", "activemq-broker"),
                    new ModuleRef("org.apache.activemq", "activemq-client"),
                    new ModuleRef("org.apache.activemq", "activemq-openwire-legacy"),
                    new ModuleRef("org.apache.activemq", "activemq-kahadb-store")
            )),

            // Jersey RI bundle -> core same-version Jersey modules
            Map.entry("org.glassfish.jersey.bundles:jaxrs-ri", List.of(
                    new ModuleRef("org.glassfish.jersey.core", "jersey-common"),
                    new ModuleRef("org.glassfish.jersey.core", "jersey-server"),
                    new ModuleRef("org.glassfish.jersey.core", "jersey-client")
            ))
    );

    private BundledArtifactAliases() {
    }

    /**
     * Returns same-version underlying module coordinates packaged inside {@code component},
     * or an empty list if {@code component} is not a known bundled artifact.
     */
    public static List<ComponentCoordinate> aliasesOf(ComponentCoordinate component) {
        Objects.requireNonNull(component, "component must not be null");
        List<ModuleRef> refs = ALIAS_MAP.get(component.groupArtifact());
        if (refs == null || refs.isEmpty()) {
            return List.of();
        }
        List<ComponentCoordinate> aliases = new ArrayList<>(refs.size());
        for (ModuleRef ref : refs) {
            aliases.add(ComponentCoordinate.of(ref.groupId(), ref.artifactId(), component.version()));
        }
        return List.copyOf(aliases);
    }

    public static boolean hasAliases(ComponentCoordinate component) {
        Objects.requireNonNull(component, "component must not be null");
        return ALIAS_MAP.containsKey(component.groupArtifact());
    }
}
