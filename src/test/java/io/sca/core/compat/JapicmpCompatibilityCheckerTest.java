package io.sca.core.compat;

import io.sca.core.model.CompatibilityResult;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import javax.tools.JavaCompiler;
import javax.tools.ToolProvider;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.jar.JarEntry;
import java.util.jar.JarOutputStream;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class JapicmpCompatibilityCheckerTest {

    @Test
    void detectsCompatibleMinorChangeAndBreakingMethodRemoval(@TempDir Path tempDir) throws IOException {
        Path v1Jar = compileToJar(tempDir.resolve("v1"), "demo-1.0.0.jar", """
                package demo.api;
                public class Greeter {
                    public String greet(String name) {
                        return "Hello " + name;
                    }
                }
                """);

        Path v11Jar = compileToJar(tempDir.resolve("v11"), "demo-1.1.0.jar", """
                package demo.api;
                public class Greeter {
                    public String greet(String name) {
                        return "Hello " + name;
                    }
                    public String greetFormal(String name) {
                        return "Good day, " + name;
                    }
                }
                """);

        Path v2BreakingJar = compileToJar(tempDir.resolve("v2"), "demo-2.0.0.jar", """
                package demo.api;
                public class Greeter {
                    public String greetFormal(String name) {
                        return "Good day, " + name;
                    }
                }
                """);

        JapicmpCompatibilityChecker checker = new JapicmpCompatibilityChecker();

        CompatibilityResult compatible = checker.check(v1Jar, "1.0.0", v11Jar, "1.1.0");
        assertTrue(compatible.checked());
        assertTrue(compatible.binaryCompatible());
        assertTrue(compatible.breakingChanges().isEmpty());

        CompatibilityResult breaking = checker.check(v1Jar, "1.0.0", v2BreakingJar, "2.0.0");
        assertTrue(breaking.checked());
        assertFalse(breaking.binaryCompatible());
        assertFalse(breaking.breakingChanges().isEmpty());
        assertTrue(breaking.breakingChanges().stream().anyMatch(msg -> msg.contains("METHOD_REMOVED") && msg.contains("greet")));
    }

    private static Path compileToJar(Path workDir, String jarName, String sourceCode) throws IOException {
        Path srcDir = workDir.resolve("src/demo/api");
        Path classesDir = workDir.resolve("classes");
        Files.createDirectories(srcDir);
        Files.createDirectories(classesDir);

        Path javaFile = srcDir.resolve("Greeter.java");
        Files.writeString(javaFile, sourceCode);

        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        assertNotNull(compiler, "JDK JavaCompiler is required to run bytecode compatibility test");
        int exitCode = compiler.run(null, null, null,
                "-d", classesDir.toString(),
                javaFile.toString());
        assertTrue(exitCode == 0, "Compilation of sample class failed");

        Path jarPath = workDir.resolve(jarName);
        try (JarOutputStream jos = new JarOutputStream(Files.newOutputStream(jarPath))) {
            Path classFile = classesDir.resolve("demo/api/Greeter.class");
            jos.putNextEntry(new JarEntry("demo/api/Greeter.class"));
            jos.write(Files.readAllBytes(classFile));
            jos.closeEntry();
        }
        return jarPath;
    }
}
