package io.sca.core.compat;

import io.sca.core.model.CompatibilityResult;
import io.sca.core.model.SourceUsage;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Scans target project source files ({@code src/main/java}, {@code src/main/kotlin}, {@code src/main/groovy})
 * to detect:
 * <ol>
 *     <li>Concrete references to classes packaged inside a vulnerable dependency JAR (Option A).</li>
 *     <li>Concrete references to classes/members reported in {@code japicmp} breaking changes.</li>
 * </ol>
 *
 * <p>All vulnerabilities and all {@code japicmp} breaking changes are always preserved intact;
 * this scanner only enriches results with exact {@code filePath:lineNumber} usage information.</p>
 */
public final class SourceUsageScanner {

    private static final Logger log = LoggerFactory.getLogger(SourceUsageScanner.class);
    private static final Set<String> SOURCE_EXTENSIONS = Set.of(".java", ".kt", ".groovy");
    private static final Set<String> SKIPPED_DIRS = Set.of(
            ".git", ".gradle", ".idea", "build", "target", "node_modules", "out"
    );
    private static final Pattern IMPORT_PATTERN = Pattern.compile(
            "^\\s*import\\s+(static\\s+)?([\\w$.*]+)\\s*;?\\s*$"
    );
    private static final Pattern PACKAGE_PATTERN = Pattern.compile(
            "^\\s*package\\s+([\\w.]+)\\s*;?\\s*$"
    );
    private static final int MAX_REPORTED_USAGES = 25;
    private static final long MAX_FILE_BYTES = 2L * 1024 * 1024; // 2MB guard

    private final Path projectRoot;
    private List<SourceFile> cachedSourceFiles;
    private final Map<Path, JarClassIndex> jarIndexCache = new HashMap<>();

    public SourceUsageScanner(Path projectRoot) {
        this.projectRoot = projectRoot != null ? projectRoot.toAbsolutePath().normalize() : null;
    }

    /**
     * Enriches a {@link CompatibilityResult} with exact project source usages for any reported
     * breaking changes WITHOUT removing or hiding any breaking change entries.
     */
    public CompatibilityResult enrichCompatibilityResult(
            CompatibilityResult rawResult,
            String oldVersion,
            String newVersion
    ) {
        if (rawResult == null || !rawResult.checked() || rawResult.breakingChanges().isEmpty()) {
            return rawResult;
        }

        Set<SourceUsage> usages = new LinkedHashSet<>();
        for (String breakingChange : rawResult.breakingChanges()) {
            ParsedBreakingChange parsed = ParsedBreakingChange.parse(breakingChange);
            if (parsed == null) {
                continue;
            }
            for (SourceUsage usage : findBreakingUsages(parsed)) {
                if (usages.size() < MAX_REPORTED_USAGES) {
                    usages.add(usage);
                }
            }
        }

        List<SourceUsage> usageList = List.copyOf(usages);
        String summary = buildEnrichedSummary(
                rawResult.breakingChanges().size(),
                usageList,
                oldVersion,
                newVersion,
                rawResult.binaryCompatible(),
                rawResult.sourceCompatible()
        );
        return CompatibilityResult.incompatible(
                rawResult.binaryCompatible(),
                rawResult.sourceCompatible(),
                rawResult.breakingChanges(),
                summary,
                usageList
        );
    }

    /**
     * Scans project source files to find every file referencing classes packaged inside {@code jarPath}.
     */
    public List<SourceUsage> findLibraryUsages(Path jarPath) {
        if (projectRoot == null || jarPath == null || !Files.isRegularFile(jarPath)) {
            return List.of();
        }
        List<SourceFile> files = loadSourceFiles();
        if (files.isEmpty()) {
            return List.of();
        }
        JarClassIndex index = indexJar(jarPath);
        if (index.isEmpty()) {
            return List.of();
        }

        Map<String, SourceUsage> dedupedByFileAndSymbol = new LinkedHashMap<>();
        for (SourceFile file : files) {
            if (dedupedByFileAndSymbol.size() >= MAX_REPORTED_USAGES) {
                break;
            }

            // 1. Fast check against explicit imports (`import pkg.Class;` / `import static pkg.Class.member;`)
            for (ImportEntry imp : file.explicitImports()) {
                if (index.fqcnToSimpleName().containsKey(imp.fqcn())) {
                    String simpleName = index.fqcnToSimpleName().get(imp.fqcn());
                    int usageLine = findFirstNonImportWordLine(file.lines(), simpleName);
                    int line = usageLine > 0 ? usageLine : imp.lineNumber();
                    String key = file.relativePath() + "|" + simpleName;
                    dedupedByFileAndSymbol.putIfAbsent(
                            key,
                            SourceUsage.libraryUsage(file.relativePath(), line, simpleName)
                    );
                    if (dedupedByFileAndSymbol.size() >= MAX_REPORTED_USAGES) {
                        break;
                    }
                }
            }

            if (dedupedByFileAndSymbol.size() >= MAX_REPORTED_USAGES) {
                break;
            }

            // 2. Wildcard imports (`import pkg.*;`) and same-package files
            Set<String> candidatePackages = new LinkedHashSet<>(file.wildcardPackages());
            if (!file.packageName().isEmpty()) {
                candidatePackages.add(file.packageName());
            }
            for (String pkg : candidatePackages) {
                Set<String> classesInPkg = index.packageToSimpleNames().get(pkg);
                if (classesInPkg == null) {
                    continue;
                }
                for (String simpleName : classesInPkg) {
                    if (!file.content().contains(simpleName)) {
                        continue;
                    }
                    int line = findFirstNonImportWordLine(file.lines(), simpleName);
                    if (line > 0) {
                        String key = file.relativePath() + "|" + simpleName;
                        dedupedByFileAndSymbol.putIfAbsent(
                                key,
                                SourceUsage.libraryUsage(file.relativePath(), line, simpleName)
                        );
                        if (dedupedByFileAndSymbol.size() >= MAX_REPORTED_USAGES) {
                            break;
                        }
                    }
                }
                if (dedupedByFileAndSymbol.size() >= MAX_REPORTED_USAGES) {
                    break;
                }
            }

            if (dedupedByFileAndSymbol.size() >= MAX_REPORTED_USAGES) {
                break;
            }

            // 3. Inline fully-qualified class references (e.g., `org.apache.foo.Bar.call()` without import)
            for (Map.Entry<String, Set<String>> pkgEntry : index.packageToSimpleNames().entrySet()) {
                String pkgPrefix = pkgEntry.getKey() + ".";
                if (!file.content().contains(pkgPrefix)) {
                    continue;
                }
                for (String simpleName : pkgEntry.getValue()) {
                    String fqcn = pkgPrefix + simpleName;
                    int line = findFirstNonImportLiteralLine(file.lines(), fqcn);
                    if (line > 0) {
                        String key = file.relativePath() + "|" + simpleName;
                        dedupedByFileAndSymbol.putIfAbsent(
                                key,
                                SourceUsage.libraryUsage(file.relativePath(), line, simpleName)
                        );
                        if (dedupedByFileAndSymbol.size() >= MAX_REPORTED_USAGES) {
                            break;
                        }
                    }
                }
                if (dedupedByFileAndSymbol.size() >= MAX_REPORTED_USAGES) {
                    break;
                }
            }
        }

        return List.copyOf(dedupedByFileAndSymbol.values());
    }

    /**
     * Scans project source files for concrete references to a parsed breaking change.
     */
    public List<SourceUsage> findBreakingUsages(ParsedBreakingChange change) {
        if (projectRoot == null || change == null) {
            return List.of();
        }
        List<SourceFile> files = loadSourceFiles();
        if (files.isEmpty()) {
            return List.of();
        }

        String fqcnDot = change.fqcn().replace('$', '.');
        String pkg = change.packageName();
        String simpleName = change.simpleClassName();
        String memberName = change.memberName();

        Pattern simpleNameWord = Pattern.compile("\\b" + Pattern.quote(simpleName) + "\\b");
        Pattern memberWord = (memberName != null && !memberName.equals("<init>"))
                ? Pattern.compile("\\b" + Pattern.quote(memberName) + "\\b")
                : null;

        List<SourceUsage> results = new ArrayList<>();
        for (SourceFile file : files) {
            int classRefLine = findClassReferenceLine(file, fqcnDot, pkg, simpleName, simpleNameWord);
            if (classRefLine < 0) {
                continue;
            }

            if (memberWord != null) {
                int memberLine = findFirstNonImportPatternLine(file.lines(), memberWord);
                if (memberLine > 0) {
                    results.add(SourceUsage.breakingUsage(
                            file.relativePath(),
                            memberLine,
                            change.displaySymbol(),
                            change.raw()
                    ));
                }
            } else {
                results.add(SourceUsage.breakingUsage(
                        file.relativePath(),
                        classRefLine,
                        change.displaySymbol(),
                        change.raw()
                ));
            }
        }
        return results;
    }

    private JarClassIndex indexJar(Path jarPath) {
        Path normalized = jarPath.toAbsolutePath().normalize();
        JarClassIndex cached = jarIndexCache.get(normalized);
        if (cached != null) {
            return cached;
        }

        Map<String, String> fqcnToSimple = new LinkedHashMap<>();
        Map<String, Set<String>> pkgToSimple = new LinkedHashMap<>();

        try (JarFile jarFile = new JarFile(normalized.toFile())) {
            Enumeration<JarEntry> entries = jarFile.entries();
            while (entries.hasMoreElements()) {
                JarEntry entry = entries.nextElement();
                String name = entry.getName();
                if (entry.isDirectory()
                        || !name.endsWith(".class")
                        || name.startsWith("META-INF/")
                        || name.contains("$")
                        || name.endsWith("module-info.class")
                        || name.endsWith("package-info.class")) {
                    continue;
                }
                String classPath = name.substring(0, name.length() - ".class".length());
                int lastSlash = classPath.lastIndexOf('/');
                if (lastSlash <= 0 || lastSlash + 1 >= classPath.length()) {
                    continue; // ignore default-package classes
                }
                String pkg = classPath.substring(0, lastSlash).replace('/', '.');
                String simple = classPath.substring(lastSlash + 1);
                String fqcn = pkg + "." + simple;

                fqcnToSimple.put(fqcn, simple);
                pkgToSimple.computeIfAbsent(pkg, k -> new LinkedHashSet<>()).add(simple);
            }
        } catch (IOException e) {
            log.debug("Failed to index JAR {} for source usage scanning: {}", normalized, e.getMessage());
            JarClassIndex empty = new JarClassIndex(Map.of(), Map.of());
            jarIndexCache.put(normalized, empty);
            return empty;
        }

        JarClassIndex built = new JarClassIndex(Map.copyOf(fqcnToSimple), pkgToSimple);
        jarIndexCache.put(normalized, built);
        return built;
    }

    private static int findClassReferenceLine(
            SourceFile file,
            String fqcnDot,
            String pkg,
            String simpleName,
            Pattern simpleNameWord
    ) {
        if (!file.content().contains(simpleName)) {
            return -1;
        }

        // Case 1: Explicit import or inline FQCN
        int fqcnLine = findFirstLiteralLine(file.lines(), fqcnDot);
        if (fqcnLine > 0) {
            int codeUsageLine = findFirstNonImportPatternLine(file.lines(), simpleNameWord);
            return codeUsageLine > 0 ? codeUsageLine : fqcnLine;
        }

        // Case 2: Wildcard import or same package
        if (!pkg.isEmpty() && (file.wildcardPackages().contains(pkg) || pkg.equals(file.packageName()))) {
            return findFirstNonImportPatternLine(file.lines(), simpleNameWord);
        }
        return -1;
    }

    private static int findFirstLiteralLine(List<String> lines, String needle) {
        for (int i = 0; i < lines.size(); i++) {
            if (lines.get(i).contains(needle)) {
                return i + 1;
            }
        }
        return -1;
    }

    private static int findFirstNonImportLiteralLine(List<String> lines, String needle) {
        for (int i = 0; i < lines.size(); i++) {
            String trimmed = lines.get(i).trim();
            if (trimmed.startsWith("import ") || trimmed.startsWith("package ") || trimmed.startsWith("//")) {
                continue;
            }
            if (lines.get(i).contains(needle)) {
                return i + 1;
            }
        }
        return -1;
    }

    private static int findFirstNonImportWordLine(List<String> lines, String word) {
        Pattern pattern = Pattern.compile("\\b" + Pattern.quote(word) + "\\b");
        return findFirstNonImportPatternLine(lines, pattern);
    }

    private static int findFirstNonImportPatternLine(List<String> lines, Pattern pattern) {
        for (int i = 0; i < lines.size(); i++) {
            String trimmed = lines.get(i).trim();
            if (trimmed.startsWith("import ") || trimmed.startsWith("package ") || trimmed.startsWith("//")) {
                continue;
            }
            if (pattern.matcher(lines.get(i)).find()) {
                return i + 1;
            }
        }
        return -1;
    }

    private static String buildEnrichedSummary(
            int changeCount,
            List<SourceUsage> usages,
            String oldVersion,
            String newVersion,
            boolean binaryCompatible,
            boolean sourceCompatible
    ) {
        String base = String.format(
                "Detected %d breaking change(s) between %s and %s (binaryCompatible=%s, sourceCompatible=%s)",
                changeCount, oldVersion, newVersion, binaryCompatible, sourceCompatible
        );
        if (!usages.isEmpty()) {
            Set<String> distinctFiles = new LinkedHashSet<>();
            for (SourceUsage usage : usages) {
                distinctFiles.add(usage.filePath() + ":" + usage.lineNumber());
            }
            List<String> preview = new ArrayList<>(distinctFiles);
            String fileSummary = preview.size() <= 3
                    ? String.join(", ", preview)
                    : String.join(", ", preview.subList(0, 3)) + " (+" + (preview.size() - 3) + " more)";
            return base + " — breaking API used in: " + fileSummary;
        }
        return base;
    }

    private List<SourceFile> loadSourceFiles() {
        if (cachedSourceFiles != null) {
            return cachedSourceFiles;
        }
        List<SourceFile> loaded = new ArrayList<>();
        if (projectRoot == null || !Files.isDirectory(projectRoot)) {
            cachedSourceFiles = List.of();
            return cachedSourceFiles;
        }

        List<Path> rootsToWalk = new ArrayList<>();
        Path srcMain = projectRoot.resolve("src").resolve("main");
        Path srcRoot = projectRoot.resolve("src");
        if (Files.isDirectory(srcMain)) {
            rootsToWalk.add(srcMain);
        } else if (Files.isDirectory(srcRoot)) {
            rootsToWalk.add(srcRoot);
        } else {
            rootsToWalk.add(projectRoot);
        }

        for (Path walkRoot : rootsToWalk) {
            try {
                Files.walkFileTree(walkRoot, new SimpleFileVisitor<>() {
                    @Override
                    public FileVisitResult preVisitDirectory(Path dir, BasicFileAttributes attrs) {
                        Path fileName = dir.getFileName();
                        if (fileName != null && SKIPPED_DIRS.contains(fileName.toString())) {
                            return FileVisitResult.SKIP_SUBTREE;
                        }
                        return FileVisitResult.CONTINUE;
                    }

                    @Override
                    public FileVisitResult visitFile(Path file, BasicFileAttributes attrs) {
                        if (attrs.size() > MAX_FILE_BYTES) {
                            return FileVisitResult.CONTINUE;
                        }
                        String name = file.getFileName().toString().toLowerCase(Locale.ROOT);
                        boolean isSource = SOURCE_EXTENSIONS.stream().anyMatch(name::endsWith);
                        if (!isSource) {
                            return FileVisitResult.CONTINUE;
                        }
                        try {
                            String content = Files.readString(file, StandardCharsets.UTF_8);
                            List<String> lines = content.lines().toList();
                            String relative = projectRoot.relativize(file).toString().replace('\\', '/');
                            loaded.add(parseSourceFile(relative, content, lines));
                        } catch (IOException e) {
                            log.debug("Skipping unreadable source file {}: {}", file, e.getMessage());
                        }
                        return FileVisitResult.CONTINUE;
                    }
                });
            } catch (IOException e) {
                log.debug("Failed to scan source directory {}: {}", walkRoot, e.getMessage());
            }
        }

        cachedSourceFiles = List.copyOf(loaded);
        log.debug("Indexed {} project source file(s) under {} for source usage analysis",
                cachedSourceFiles.size(), projectRoot);
        return cachedSourceFiles;
    }

    private static SourceFile parseSourceFile(String relativePath, String content, List<String> lines) {
        String packageName = "";
        List<ImportEntry> explicitImports = new ArrayList<>();
        Set<String> wildcardPackages = new HashSet<>();

        for (int i = 0; i < lines.size(); i++) {
            String line = lines.get(i);
            Matcher pkgMatcher = PACKAGE_PATTERN.matcher(line);
            if (pkgMatcher.matches()) {
                packageName = pkgMatcher.group(1);
                continue;
            }
            Matcher impMatcher = IMPORT_PATTERN.matcher(line);
            if (impMatcher.matches()) {
                boolean isStatic = impMatcher.group(1) != null;
                String target = impMatcher.group(2);
                int lineNumber = i + 1;
                if (target.endsWith(".*")) {
                    String prefix = target.substring(0, target.length() - 2);
                    if (isStatic) {
                        // `import static pkg.Class.*;` -> references `pkg.Class`
                        explicitImports.add(new ImportEntry(prefix, lineNumber));
                    } else {
                        wildcardPackages.add(prefix);
                    }
                } else if (isStatic) {
                    // `import static pkg.Class.method;` -> references `pkg.Class`
                    int lastDot = target.lastIndexOf('.');
                    if (lastDot > 0) {
                        explicitImports.add(new ImportEntry(target.substring(0, lastDot), lineNumber));
                    }
                } else {
                    explicitImports.add(new ImportEntry(target, lineNumber));
                }
            }
        }
        return new SourceFile(relativePath, packageName, content, lines, List.copyOf(explicitImports), Set.copyOf(wildcardPackages));
    }

    private record ImportEntry(String fqcn, int lineNumber) {
    }

    private record SourceFile(
            String relativePath,
            String packageName,
            String content,
            List<String> lines,
            List<ImportEntry> explicitImports,
            Set<String> wildcardPackages
    ) {
    }

    private record JarClassIndex(
            Map<String, String> fqcnToSimpleName,
            Map<String, Set<String>> packageToSimpleNames
    ) {
        boolean isEmpty() {
            return fqcnToSimpleName.isEmpty();
        }
    }

    /**
     * Parsed representation of a breaking change string emitted by {@link JapicmpCompatibilityChecker}.
     */
    public record ParsedBreakingChange(
            String raw,
            String changeType,
            String fqcn,
            String memberName
    ) {
        public static ParsedBreakingChange parse(String raw) {
            if (raw == null || raw.isBlank()) {
                return null;
            }
            int colonIdx = raw.indexOf(':');
            if (colonIdx <= 0 || colonIdx + 1 >= raw.length()) {
                return null;
            }
            String changeType = raw.substring(0, colonIdx).trim();
            String target = raw.substring(colonIdx + 1).trim();
            if (target.isEmpty()) {
                return null;
            }

            // Format 1: fqcn#methodName() or fqcn#<init>()
            int hashIdx = target.indexOf('#');
            if (hashIdx > 0) {
                String fqcn = target.substring(0, hashIdx).trim();
                String member = target.substring(hashIdx + 1).trim();
                if (member.endsWith("()")) {
                    member = member.substring(0, member.length() - 2);
                }
                return new ParsedBreakingChange(raw, changeType, fqcn, member);
            }

            // Format 2: FIELD_* -> fqcn.fieldName
            if (changeType.startsWith("FIELD_")) {
                int lastDot = target.lastIndexOf('.');
                if (lastDot > 0 && lastDot + 1 < target.length()) {
                    return new ParsedBreakingChange(
                            raw,
                            changeType,
                            target.substring(0, lastDot).trim(),
                            target.substring(lastDot + 1).trim()
                    );
                }
            }

            // Format 3: Class-level change -> fqcn
            return new ParsedBreakingChange(raw, changeType, target, null);
        }

        public String packageName() {
            int lastDot = fqcn.lastIndexOf('.');
            return lastDot > 0 ? fqcn.substring(0, lastDot) : "";
        }

        public String simpleClassName() {
            String normalized = fqcn.replace('$', '.');
            int lastDot = normalized.lastIndexOf('.');
            return lastDot >= 0 ? normalized.substring(lastDot + 1) : normalized;
        }

        public String displaySymbol() {
            String simple = simpleClassName();
            if (memberName == null || memberName.isBlank()) {
                return simple;
            }
            return "<init>".equals(memberName)
                    ? simple + "()"
                    : simple + "#" + memberName + "()";
        }
    }
}
