package io.sca.core.sbom;

import io.sca.core.model.ComponentCoordinate;
import io.sca.core.model.DependencyType;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.List;
import java.util.jar.JarEntry;
import java.util.jar.JarOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class GradleProjectExtractorTest {

    @Test
    void parsesExportedGradleGraphIntoDirectAndTransitiveComponents(@TempDir Path tempDir) throws IOException {
        Path jsonFile = tempDir.resolve("export.json");
        Files.writeString(jsonFile, """
                {
                  "projectName": "demo-gradle-app",
                  "projectVersion": "1.2.3",
                  "rootRef": "project:demo-gradle-app:1.2.3",
                  "components": [
                    {"group": "com.example", "name": "parent-starter", "version": "1.0.0"},
                    {"group": "com.example", "name": "vuln-leaf", "version": "2.0.0"}
                  ],
                  "edges": [
                    ["project:demo-gradle-app:1.2.3", "pkg:maven/com.example/parent-starter@1.0.0"],
                    ["pkg:maven/com.example/parent-starter@1.0.0", "pkg:maven/com.example/vuln-leaf@2.0.0"]
                  ]
                }
                """);

        GradleProjectExtractor extractor = new GradleProjectExtractor();
        SbomParseResult result = extractor.parseExportJson(jsonFile);

        assertEquals("demo-gradle-app", result.projectName());
        assertEquals("1.2.3", result.projectVersion());
        assertEquals(2, result.components().size());

        ComponentCoordinate parent = ComponentCoordinate.of("com.example", "parent-starter", "1.0.0");
        ComponentCoordinate leaf = ComponentCoordinate.of("com.example", "vuln-leaf", "2.0.0");

        assertEquals(DependencyType.DIRECT, result.dependencyGraph().classify(parent));
        assertEquals(DependencyType.TRANSITIVE, result.dependencyGraph().classify(leaf));
        assertEquals(List.of(parent), result.dependencyGraph().findRootParents(leaf));
    }

    @Test
    void findsGradleWrapperWalkingUpFromSubproject(@TempDir Path rootDir) throws IOException {
        Path subDir = rootDir.resolve("services/api");
        Files.createDirectories(subDir);
        Path gradlew = rootDir.resolve("gradlew");
        Files.writeString(gradlew, "#!/bin/sh\n");
        gradlew.toFile().setExecutable(true);

        GradleProjectExtractor.GradleInvocation inv = GradleProjectExtractor.resolveGradleInvocation(subDir);
        assertEquals(rootDir, inv.workingDir());
        assertTrue(inv.commandPrefix().get(0).endsWith("gradlew"));
    }

    @Test
    void extractsRealGradleProjectOfflineUsingLocalMavenRepo(@TempDir Path tempDir) throws IOException {
        // Locate this repository's Gradle wrapper so the test uses the already-installed Gradle distribution offline
        Path repoRoot = findRepoRoot();
        Path projectDir = tempDir.resolve("sample-gradle-project");
        Files.createDirectories(projectDir.resolve("gradle/wrapper"));
        Files.copy(repoRoot.resolve("gradlew"), projectDir.resolve("gradlew"), StandardCopyOption.COPY_ATTRIBUTES);
        if (Files.exists(repoRoot.resolve("gradlew.bat"))) {
            Files.copy(repoRoot.resolve("gradlew.bat"), projectDir.resolve("gradlew.bat"));
        }
        Files.copy(
                repoRoot.resolve("gradle/wrapper/gradle-wrapper.jar"),
                projectDir.resolve("gradle/wrapper/gradle-wrapper.jar")
        );
        Files.copy(
                repoRoot.resolve("gradle/wrapper/gradle-wrapper.properties"),
                projectDir.resolve("gradle/wrapper/gradle-wrapper.properties")
        );
        projectDir.resolve("gradlew").toFile().setExecutable(true);

        // Create a tiny offline file-based Maven repository: parent-lib:1.0.0 -> child-lib:2.0.0
        Path localRepo = tempDir.resolve("maven-repo");
        writeDummyArtifact(localRepo, "com.example", "child-lib", "2.0.0", """
                <project xmlns="http://maven.apache.org/POM/4.0.0">
                  <modelVersion>4.0.0</modelVersion>
                  <groupId>com.example</groupId>
                  <artifactId>child-lib</artifactId>
                  <version>2.0.0</version>
                </project>
                """);
        writeDummyArtifact(localRepo, "com.example", "parent-lib", "1.0.0", """
                <project xmlns="http://maven.apache.org/POM/4.0.0">
                  <modelVersion>4.0.0</modelVersion>
                  <groupId>com.example</groupId>
                  <artifactId>parent-lib</artifactId>
                  <version>1.0.0</version>
                  <dependencies>
                    <dependency>
                      <groupId>com.example</groupId>
                      <artifactId>child-lib</artifactId>
                      <version>2.0.0</version>
                    </dependency>
                  </dependencies>
                </project>
                """);

        Files.writeString(projectDir.resolve("settings.gradle"), "rootProject.name = 'sample-gradle-app'\n");
        Files.writeString(projectDir.resolve("build.gradle"), """
                plugins {
                    id 'java'
                }
                version = '0.9.0'
                repositories {
                    maven { url = uri('%s') }
                }
                dependencies {
                    implementation 'com.example:parent-lib:1.0.0'
                }
                """.formatted(localRepo.toUri()));

        GradleProjectExtractor extractor = new GradleProjectExtractor();
        SbomParseResult result = extractor.extract(projectDir);

        assertEquals("sample-gradle-app", result.projectName());
        assertEquals("0.9.0", result.projectVersion());
        assertEquals(2, result.components().size());

        ComponentCoordinate parent = ComponentCoordinate.of("com.example", "parent-lib", "1.0.0");
        ComponentCoordinate child = ComponentCoordinate.of("com.example", "child-lib", "2.0.0");
        assertEquals(DependencyType.DIRECT, result.dependencyGraph().classify(parent));
        assertEquals(DependencyType.TRANSITIVE, result.dependencyGraph().classify(child));
        assertEquals(List.of(parent), result.dependencyGraph().findRootParents(child));
    }

    private static Path findRepoRoot() {
        Path cursor = Path.of("").toAbsolutePath().normalize();
        while (cursor != null) {
            if (Files.isRegularFile(cursor.resolve("gradlew"))) {
                return cursor;
            }
            cursor = cursor.getParent();
        }
        throw new IllegalStateException("Could not locate gradlew in ancestor directories");
    }

    private static void writeDummyArtifact(
            Path repoDir,
            String groupId,
            String artifactId,
            String version,
            String pomXml
    ) throws IOException {
        Path artifactDir = repoDir.resolve(groupId.replace('.', '/'))
                .resolve(artifactId)
                .resolve(version);
        Files.createDirectories(artifactDir);
        Files.writeString(artifactDir.resolve(artifactId + "-" + version + ".pom"), pomXml);
        Path jarPath = artifactDir.resolve(artifactId + "-" + version + ".jar");
        try (JarOutputStream jos = new JarOutputStream(Files.newOutputStream(jarPath))) {
            jos.putNextEntry(new JarEntry("META-INF/MANIFEST.MF"));
            jos.write("Manifest-Version: 1.0\n".getBytes());
            jos.closeEntry();
        }
    }
}
