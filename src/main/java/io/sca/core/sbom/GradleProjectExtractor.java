package io.sca.core.sbom;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.sca.core.ScaException;
import io.sca.core.model.ComponentCoordinate;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.TimeUnit;

/**
 * Extracts the resolved Maven component list and direct/transitive dependency graph directly
 * from a Gradle project ({@code build.gradle} / {@code build.gradle.kts}, single or multi-module)
 * without requiring any Gradle plugin installation in the target project.
 *
 * <p>Internally invokes the target project's Gradle Wrapper ({@code ./gradlew} / {@code gradlew.bat},
 * falling back to {@code gradle} on {@code PATH}) with a lightweight temporary {@code --init-script}
 * that inspects {@code runtimeClasspath} (or {@code compileClasspath}) and exports the resolved
 * dependency graph as JSON.</p>
 */
public final class GradleProjectExtractor {

    private static final Logger log = LoggerFactory.getLogger(GradleProjectExtractor.class);
    public static final String DEFAULT_CONFIGURATION = "runtimeClasspath";
    private static final Duration DEFAULT_TIMEOUT = Duration.ofMinutes(5);
    private static final int MAX_CAPTURED_LOG_LINES = 40;

    private static final String INIT_SCRIPT = """
            import groovy.json.JsonOutput
            import org.gradle.api.artifacts.component.ModuleComponentIdentifier
            import org.gradle.api.artifacts.component.ProjectComponentIdentifier
            import org.gradle.api.artifacts.result.ResolvedDependencyResult

            gradle.rootProject { root ->
                root.tasks.register('_scaExportDependencies') {
                    doLast {
                        def exportFileProp = root.findProperty('scaExportFile')
                        if (!exportFileProp) {
                            throw new IllegalStateException('Missing -PscaExportFile property')
                        }
                        def requestedConfig = (root.findProperty('scaExportConfig') ?: 'runtimeClasspath').toString()
                        def targetDirProp = root.findProperty('scaTargetDir')
                        String targetDirCanonical = targetDirProp ? new File(targetDirProp.toString()).canonicalPath : null

                        String rootName = root.name ?: 'gradle-project'
                        String rootVersion = (root.version != null && root.version.toString() != 'unspecified')
                                ? root.version.toString() : ''
                        String rootRef = "project:${rootName}:${rootVersion}"

                        Map<String, Map<String, String>> componentsByPurl = new LinkedHashMap<>()
                        Set<String> edgeKeys = new LinkedHashSet<>()
                        List<List<String>> edges = new ArrayList<>()

                        def extractCoord = { node ->
                            if (!(node.id instanceof ModuleComponentIdentifier)) {
                                return null
                            }
                            ModuleComponentIdentifier mci = (ModuleComponentIdentifier) node.id
                            String g = mci.group
                            String a = mci.module
                            String v = mci.version
                            if (!g || !a || !v || v == 'unspecified') {
                                return null
                            }
                            return [group: g, name: a, version: v]
                        }

                        root.allprojects.each { proj ->
                            if (targetDirCanonical != null) {
                                String projPath = proj.projectDir.canonicalPath
                                if (projPath != targetDirCanonical && !projPath.startsWith(targetDirCanonical + File.separator)) {
                                    return
                                }
                            }

                            def cfg = proj.configurations.findByName(requestedConfig)
                            if (cfg == null || !cfg.canBeResolved) {
                                cfg = proj.configurations.findByName('compileClasspath')
                            }
                            if (cfg == null || !cfg.canBeResolved) {
                                return
                            }

                            def resRoot = cfg.incoming.resolutionResult.root
                            def refFor = { node ->
                                if (node.id == resRoot.id || node.id instanceof ProjectComponentIdentifier) {
                                    return rootRef
                                }
                                def c = extractCoord(node)
                                return c != null ? "pkg:maven/${c.group}/${c.name}@${c.version}" : null
                            }

                            Set visited = new HashSet()
                            Deque queue = new ArrayDeque()
                            visited.add(resRoot.id)
                            queue.add(resRoot)

                            while (!queue.isEmpty()) {
                                def current = queue.poll()
                                String currentRef = refFor(current)

                                current.dependencies.each { dep ->
                                    if (!(dep instanceof ResolvedDependencyResult)) {
                                        return
                                    }
                                    def selected = ((ResolvedDependencyResult) dep).selected
                                    String childRef = refFor(selected)
                                    if (childRef == null) {
                                        return
                                    }

                                    def coord = extractCoord(selected)
                                    if (coord != null) {
                                        componentsByPurl.putIfAbsent(childRef, coord)
                                    }

                                    if (currentRef != null && currentRef != childRef) {
                                        String key = currentRef + '->' + childRef
                                        if (edgeKeys.add(key)) {
                                            edges.add([currentRef, childRef])
                                        }
                                    }

                                    if (visited.add(selected.id)) {
                                        queue.add(selected)
                                    }
                                }
                            }
                        }

                        def payload = [
                                projectName   : rootName,
                                projectVersion: rootVersion,
                                rootRef       : rootRef,
                                components    : new ArrayList<>(componentsByPurl.values()),
                                edges         : edges
                        ]
                        File outFile = new File(exportFileProp.toString())
                        if (outFile.parentFile != null) {
                            outFile.parentFile.mkdirs()
                        }
                        outFile.setText(JsonOutput.toJson(payload), 'UTF-8')
                    }
                }
            }
            """;

    private final ObjectMapper objectMapper;
    private final Duration timeout;

    public GradleProjectExtractor() {
        this(DEFAULT_TIMEOUT);
    }

    public GradleProjectExtractor(Duration timeout) {
        this.objectMapper = new ObjectMapper();
        this.timeout = Objects.requireNonNull(timeout, "timeout must not be null");
    }

    /**
     * Checks whether the given directory contains a Gradle build script ({@code build.gradle},
     * {@code build.gradle.kts}, {@code settings.gradle}, or {@code settings.gradle.kts}).
     */
    public static boolean isGradleProjectDir(Path dir) {
        if (dir == null || !Files.isDirectory(dir)) {
            return false;
        }
        return Files.isRegularFile(dir.resolve("build.gradle"))
                || Files.isRegularFile(dir.resolve("build.gradle.kts"))
                || Files.isRegularFile(dir.resolve("settings.gradle"))
                || Files.isRegularFile(dir.resolve("settings.gradle.kts"));
    }

    public SbomParseResult extract(Path gradleProjectOrBuildFile) {
        return extract(gradleProjectOrBuildFile, DEFAULT_CONFIGURATION);
    }

    public SbomParseResult extract(Path gradleProjectOrBuildFile, String configurationName) {
        Objects.requireNonNull(gradleProjectOrBuildFile, "gradleProjectOrBuildFile must not be null");
        Path normalized = gradleProjectOrBuildFile.toAbsolutePath().normalize();
        Path targetDir = Files.isRegularFile(normalized) ? normalized.getParent() : normalized;
        if (targetDir == null || !Files.isDirectory(targetDir)) {
            throw new ScaException("Gradle project directory does not exist: " + normalized);
        }
        if (!isGradleProjectDir(targetDir)) {
            throw new ScaException("No Gradle build file (build.gradle / build.gradle.kts / settings.gradle) found in: " + targetDir);
        }

        String effectiveConfig = (configurationName == null || configurationName.isBlank())
                ? DEFAULT_CONFIGURATION
                : configurationName.trim();

        GradleInvocation invocation = resolveGradleInvocation(targetDir);

        Path initScript = null;
        Path exportFile = null;
        try {
            initScript = Files.createTempFile("sca-gradle-init-", ".gradle");
            exportFile = Files.createTempFile("sca-gradle-deps-", ".json");
            Files.writeString(initScript, INIT_SCRIPT, StandardCharsets.UTF_8);

            List<String> command = new ArrayList<>(invocation.commandPrefix());
            command.add("--console=plain");
            command.add("-Dorg.gradle.configuration-cache=false");
            command.add("--init-script");
            command.add(initScript.toAbsolutePath().toString());
            command.add(":_scaExportDependencies");
            command.add("-PscaExportFile=" + exportFile.toAbsolutePath());
            command.add("-PscaExportConfig=" + effectiveConfig);
            if (!invocation.workingDir().equals(targetDir)) {
                command.add("-PscaTargetDir=" + targetDir.toAbsolutePath());
            }

            log.info("Extracting Gradle dependencies from {} using {}", targetDir, invocation.commandPrefix());

            ProcessBuilder pb = new ProcessBuilder(command);
            pb.directory(invocation.workingDir().toFile());
            pb.redirectErrorStream(true);

            Process process = pb.start();
            Deque<String> tailLines = new ArrayDeque<>(MAX_CAPTURED_LOG_LINES);
            try (BufferedReader reader = new BufferedReader(
                    new InputStreamReader(process.getInputStream(), StandardCharsets.UTF_8))) {
                String line;
                while ((line = reader.readLine()) != null) {
                    if (tailLines.size() >= MAX_CAPTURED_LOG_LINES) {
                        tailLines.removeFirst();
                    }
                    tailLines.addLast(line);
                    log.debug("[gradle] {}", line);
                }
            }

            boolean finished = process.waitFor(timeout.toMillis(), TimeUnit.MILLISECONDS);
            if (!finished) {
                process.destroyForcibly();
                throw new ScaException("Timed out after " + timeout.toSeconds()
                        + "s while extracting Gradle dependencies from: " + targetDir);
            }

            int exitCode = process.exitValue();
            if (exitCode != 0) {
                String details = String.join("\n", tailLines);
                throw new ScaException("Gradle dependency extraction failed (exit code " + exitCode
                        + ") for " + targetDir + ":\n" + details);
            }

            if (!Files.isRegularFile(exportFile) || Files.size(exportFile) == 0) {
                throw new ScaException("Gradle dependency export produced no output for: " + targetDir);
            }

            SbomParseResult result = parseExportJson(exportFile);
            log.info("Extracted {} Maven component(s) from Gradle project {} ({})",
                    result.components().size(), result.projectName(), targetDir);
            return result;
        } catch (IOException e) {
            throw new ScaException("Failed to run Gradle dependency extraction for: " + targetDir, e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new ScaException("Interrupted while extracting Gradle dependencies for: " + targetDir, e);
        } finally {
            deleteQuietly(initScript);
            deleteQuietly(exportFile);
        }
    }

    SbomParseResult parseExportJson(Path exportJsonPath) throws IOException {
        JsonNode root = objectMapper.readTree(exportJsonPath.toFile());
        String projectName = root.path("projectName").asText("gradle-project");
        String projectVersion = root.path("projectVersion").asText("");
        String rootRef = root.path("rootRef").asText("project:" + projectName + ":" + projectVersion);

        DependencyGraph.Builder graphBuilder = DependencyGraph.builder().rootRef(rootRef);
        Map<String, ComponentCoordinate> componentsByGav = new LinkedHashMap<>();

        JsonNode componentsNode = root.path("components");
        if (componentsNode.isArray()) {
            for (JsonNode item : componentsNode) {
                String group = item.path("group").asText("").trim();
                String name = item.path("name").asText("").trim();
                String version = item.path("version").asText("").trim();
                if (group.isEmpty() || name.isEmpty() || version.isEmpty() || "unspecified".equals(version)) {
                    continue;
                }
                ComponentCoordinate coord = ComponentCoordinate.of(group, name, version);
                componentsByGav.putIfAbsent(coord.gav(), coord);
                graphBuilder.registerComponent(coord.purl(), coord);
            }
        }

        JsonNode edgesNode = root.path("edges");
        if (edgesNode.isArray()) {
            for (JsonNode edge : edgesNode) {
                if (edge.isArray() && edge.size() >= 2) {
                    String from = edge.get(0).asText("");
                    String to = edge.get(1).asText("");
                    if (!from.isBlank() && !to.isBlank() && !from.equals(to)) {
                        graphBuilder.addEdge(from, to);
                    }
                }
            }
        }

        return new SbomParseResult(
                projectName,
                projectVersion,
                null,
                List.copyOf(componentsByGav.values()),
                graphBuilder.build()
        );
    }

    static GradleInvocation resolveGradleInvocation(Path targetDir) {
        boolean isWindows = System.getProperty("os.name", "")
                .toLowerCase(Locale.ROOT)
                .contains("win");
        String wrapperName = isWindows ? "gradlew.bat" : "gradlew";

        // Walk upward to find the Gradle root containing gradlew / settings.gradle
        Path cursor = targetDir;
        Path settingsRoot = null;
        while (cursor != null) {
            Path wrapper = cursor.resolve(wrapperName);
            if (Files.isRegularFile(wrapper)) {
                List<String> cmd;
                if (isWindows) {
                    cmd = List.of("cmd", "/c", wrapper.toAbsolutePath().toString());
                } else if (Files.isExecutable(wrapper)) {
                    cmd = List.of(wrapper.toAbsolutePath().toString());
                } else {
                    cmd = List.of("sh", wrapper.toAbsolutePath().toString());
                }
                return new GradleInvocation(cursor, cmd);
            }
            if (settingsRoot == null && (Files.isRegularFile(cursor.resolve("settings.gradle"))
                    || Files.isRegularFile(cursor.resolve("settings.gradle.kts")))) {
                settingsRoot = cursor;
            }
            cursor = cursor.getParent();
        }

        Path workingDir = settingsRoot != null ? settingsRoot : targetDir;
        List<String> fallbackCmd = isWindows ? List.of("cmd", "/c", "gradle") : List.of("gradle");
        return new GradleInvocation(workingDir, fallbackCmd);
    }

    private static void deleteQuietly(Path path) {
        if (path != null) {
            try {
                Files.deleteIfExists(path);
            } catch (IOException ignored) {
                // Best-effort cleanup
            }
        }
    }

    record GradleInvocation(Path workingDir, List<String> commandPrefix) {
    }
}
