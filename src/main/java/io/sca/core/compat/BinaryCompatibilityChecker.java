package io.sca.core.compat;

import io.sca.core.model.CompatibilityResult;

import java.nio.file.Path;

/**
 * Verifies bytecode binary/source compatibility between two versions of a JAR artifact.
 */
public interface BinaryCompatibilityChecker {

    CompatibilityResult check(Path oldJar, String oldVersion, Path newJar, String newVersion);
}
