package io.sca.core.compat;

import io.sca.core.model.CompatibilityResult;
import japicmp.cmp.JApiCmpArchive;
import japicmp.cmp.JarArchiveComparator;
import japicmp.cmp.JarArchiveComparatorOptions;
import japicmp.config.Options;
import japicmp.model.AccessModifier;
import japicmp.model.JApiClass;
import japicmp.model.JApiCompatibilityChange;
import japicmp.model.JApiConstructor;
import japicmp.model.JApiField;
import japicmp.model.JApiMethod;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;

/**
 * {@link BinaryCompatibilityChecker} implementation backed by {@code japicmp}.
 * Compares public and protected APIs between an old JAR and a candidate upgrade JAR
 * to detect bytecode-level breaking changes (removed classes/methods, signature changes, etc.).
 */
public final class JapicmpCompatibilityChecker implements BinaryCompatibilityChecker {

    private static final Logger log = LoggerFactory.getLogger(JapicmpCompatibilityChecker.class);
    private static final int MAX_REPORTED_BREAKING_CHANGES = 50;

    @Override
    public CompatibilityResult check(Path oldJar, String oldVersion, Path newJar, String newVersion) {
        Objects.requireNonNull(oldJar, "oldJar must not be null");
        Objects.requireNonNull(newJar, "newJar must not be null");

        if (!Files.isRegularFile(oldJar)) {
            return CompatibilityResult.notChecked("Old JAR file not found: " + oldJar);
        }
        if (!Files.isRegularFile(newJar)) {
            return CompatibilityResult.notChecked("Candidate JAR file not found: " + newJar);
        }

        try {
            Options options = Options.newDefault();
            options.setAccessModifier(AccessModifier.PROTECTED);
            options.setOutputOnlyModifications(true);
            options.setIgnoreMissingClasses(true);

            JarArchiveComparatorOptions comparatorOptions = JarArchiveComparatorOptions.of(options);
            JarArchiveComparator comparator = new JarArchiveComparator(comparatorOptions);

            JApiCmpArchive oldArchive = new JApiCmpArchive(oldJar.toFile(), oldVersion);
            JApiCmpArchive newArchive = new JApiCmpArchive(newJar.toFile(), newVersion);
            List<JApiClass> classes = comparator.compare(oldArchive, newArchive);

            boolean binaryCompatible = true;
            boolean sourceCompatible = true;
            Set<String> breakingChanges = new LinkedHashSet<>();

            for (JApiClass jApiClass : classes) {
                if (!jApiClass.isBinaryCompatible()) {
                    binaryCompatible = false;
                }
                if (!jApiClass.isSourceCompatible()) {
                    sourceCompatible = false;
                }
                collectBreakingChanges(jApiClass, breakingChanges);
            }

            if (binaryCompatible && breakingChanges.isEmpty()) {
                String summary = String.format(
                        "Binary compatible (%s -> %s): no breaking API changes detected",
                        oldVersion, newVersion
                );
                return CompatibilityResult.compatible(summary);
            }

            List<String> allChanges = new ArrayList<>(breakingChanges);
            int totalCount = allChanges.size();
            List<String> cappedChanges = totalCount > MAX_REPORTED_BREAKING_CHANGES
                    ? allChanges.subList(0, MAX_REPORTED_BREAKING_CHANGES)
                    : allChanges;

            String summary = String.format(
                    "Detected %d breaking change(s) between %s and %s (binaryCompatible=%s, sourceCompatible=%s)",
                    totalCount, oldVersion, newVersion, binaryCompatible, sourceCompatible
            );
            return CompatibilityResult.incompatible(binaryCompatible, sourceCompatible, cappedChanges, summary);
        } catch (Exception e) {
            log.warn("japicmp compatibility check failed for {} -> {}: {}", oldVersion, newVersion, e.getMessage());
            return CompatibilityResult.notChecked("Binary compatibility verification failed: " + e.getMessage());
        }
    }

    private static void collectBreakingChanges(JApiClass jApiClass, Set<String> out) {
        String className = jApiClass.getFullyQualifiedName();

        for (JApiCompatibilityChange change : jApiClass.getCompatibilityChanges()) {
            if (!change.isBinaryCompatible() || !change.isSourceCompatible()) {
                out.add(change.getType() + ": " + className);
            }
        }

        for (JApiMethod method : jApiClass.getMethods()) {
            for (JApiCompatibilityChange change : method.getCompatibilityChanges()) {
                if (!change.isBinaryCompatible() || !change.isSourceCompatible()) {
                    out.add(change.getType() + ": " + className + "#" + method.getName() + "()");
                }
            }
        }

        for (JApiConstructor constructor : jApiClass.getConstructors()) {
            for (JApiCompatibilityChange change : constructor.getCompatibilityChanges()) {
                if (!change.isBinaryCompatible() || !change.isSourceCompatible()) {
                    out.add(change.getType() + ": " + className + "#<init>()");
                }
            }
        }

        for (JApiField field : jApiClass.getFields()) {
            for (JApiCompatibilityChange change : field.getCompatibilityChanges()) {
                if (!change.isBinaryCompatible() || !change.isSourceCompatible()) {
                    out.add(change.getType() + ": " + className + "." + field.getName());
                }
            }
        }
    }
}
