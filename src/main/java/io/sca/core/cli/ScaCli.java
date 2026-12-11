package io.sca.core.cli;

import io.sca.core.ScaAnalyzer;
import io.sca.core.model.ScaReport;
import io.sca.core.model.Severity;
import io.sca.core.model.SourceUsage;
import io.sca.core.model.UpgradeRecommendation;
import io.sca.core.model.VulnerabilityFinding;
import io.sca.core.report.ReportFormat;
import io.sca.core.report.ReportWriters;
import io.sca.core.sbom.GradleProjectExtractor;

import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Unified standalone executable CLI entry point ({@code java -jar sca-analyzer-cli.jar ...})
 * enabling zero-install SCA vulnerability scanning for Maven projects ({@code pom.xml}),
 * Gradle projects ({@code build.gradle} / {@code build.gradle.kts}), and CycloneDX SBOM files.
 */
public final class ScaCli {

    private ScaCli() {
    }

    public static void main(String[] args) {
        int exitCode = execute(args, System.out, System.err);
        if (exitCode != 0) {
            System.exit(exitCode);
        }
    }

    public static int execute(String[] args, PrintStream out, PrintStream err) {
        Path pomPath = null;
        Path gradlePath = null;
        String gradleConfig = GradleProjectExtractor.DEFAULT_CONFIGURATION;
        Path sbomPath = null;
        Path sourceRoot = null;
        Path outputDir = null;
        Path cacheDir = null;
        Path localRepo = null;
        String osvUrl = null;
        String failOnSeverity = null;
        boolean simulationEnabled = true;
        boolean compatibilityCheckEnabled = true;
        boolean cacheEnabled = true;
        boolean skip = false;
        List<String> formats = new ArrayList<>();
        List<String> repositories = new ArrayList<>();
        List<String> excludePrefixes = new ArrayList<>();

        for (int i = 0; i < args.length; i++) {
            String arg = args[i];
            switch (arg) {
                case "-h", "--help" -> {
                    printUsage(out);
                    return 0;
                }
                case "--pom" -> pomPath = Path.of(requireValue(args, ++i, "--pom"));
                case "--gradle" -> gradlePath = Path.of(requireValue(args, ++i, "--gradle"));
                case "--gradle-config" -> gradleConfig = requireValue(args, ++i, "--gradle-config");
                case "--sbom" -> sbomPath = Path.of(requireValue(args, ++i, "--sbom"));
                case "--src", "--project-dir" -> sourceRoot = Path.of(requireValue(args, ++i, arg));
                case "--out", "--output" -> outputDir = Path.of(requireValue(args, ++i, arg));
                case "--formats" -> {
                    for (String part : requireValue(args, ++i, "--formats").split(",")) {
                        if (!part.isBlank()) {
                            formats.add(part.trim());
                        }
                    }
                }
                case "--exclude" -> {
                    for (String part : requireValue(args, ++i, "--exclude").split(",")) {
                        if (!part.isBlank()) {
                            excludePrefixes.add(part.trim());
                        }
                    }
                }
                case "--repo" -> repositories.add(requireValue(args, ++i, "--repo"));
                case "--fail-on" -> failOnSeverity = requireValue(args, ++i, "--fail-on");
                case "--cache-dir" -> cacheDir = Path.of(requireValue(args, ++i, "--cache-dir"));
                case "--local-repo" -> localRepo = Path.of(requireValue(args, ++i, "--local-repo"));
                case "--osv-url" -> osvUrl = requireValue(args, ++i, "--osv-url");
                case "--no-simulation" -> simulationEnabled = false;
                case "--no-compat" -> compatibilityCheckEnabled = false;
                case "--no-cache" -> cacheEnabled = false;
                case "--skip" -> skip = true;
                default -> {
                    err.println("Unknown option: " + arg);
                    printUsage(err);
                    return 2;
                }
            }
        }

        if (skip) {
            out.println("SCA check skipped (--skip).");
            return 0;
        }

        // Auto-detect input if neither --sbom, --pom, nor --gradle was explicitly specified
        if (sbomPath == null && pomPath == null && gradlePath == null) {
            Path cwd = Path.of("").toAbsolutePath().normalize();
            Path targetBom = Path.of("target/bom.json");
            Path gradleBom = Path.of("build/reports/bom.json");
            Path defaultPom = Path.of("pom.xml");
            if (Files.isRegularFile(targetBom)) {
                sbomPath = targetBom;
            } else if (Files.isRegularFile(gradleBom)) {
                sbomPath = gradleBom;
            } else if (Files.isRegularFile(defaultPom)) {
                pomPath = defaultPom;
            } else if (GradleProjectExtractor.isGradleProjectDir(cwd)) {
                gradlePath = cwd;
            } else {
                err.println("Error: No input specified and no bom.json, pom.xml, or build.gradle(.kts) was found.");
                printUsage(err);
                return 2;
            }
        }

        if (outputDir == null) {
            if (pomPath != null) {
                outputDir = Path.of("target/sca-reports");
            } else if (gradlePath != null) {
                outputDir = Path.of("build/reports/sca");
            } else {
                outputDir = Path.of("sca-reports");
            }
        }

        // Auto-detect project source root when not explicitly provided
        if (sourceRoot == null) {
            if (pomPath != null) {
                sourceRoot = pomPath.toAbsolutePath().normalize().getParent();
            } else if (gradlePath != null) {
                Path normalizedGradle = gradlePath.toAbsolutePath().normalize();
                sourceRoot = Files.isRegularFile(normalizedGradle)
                        ? normalizedGradle.getParent()
                        : normalizedGradle;
            } else if (Files.isDirectory(Path.of("src"))) {
                sourceRoot = Path.of("").toAbsolutePath().normalize();
            }
        }

        try {
            ScaAnalyzer.Builder builder = ScaAnalyzer.builder()
                    .simulationEnabled(simulationEnabled)
                    .compatibilityCheckEnabled(compatibilityCheckEnabled)
                    .cacheEnabled(cacheEnabled)
                    .excludeGroupIdPrefixes(excludePrefixes);

            if (sourceRoot != null) {
                builder.projectSourceRoot(sourceRoot);
            }
            for (String repoUrl : repositories) {
                builder.addRepository(repoUrl);
            }
            if (cacheDir != null) {
                builder.cacheDirectory(cacheDir);
            }
            if (localRepo != null) {
                builder.localMavenRepository(localRepo);
            }
            if (osvUrl != null && !osvUrl.isBlank()) {
                builder.osvApiUrl(osvUrl);
            }

            ScaAnalyzer analyzer = builder.build();
            ScaReport report;
            String sourceLabel;
            if (sbomPath != null) {
                sourceLabel = sbomPath.toString();
                report = analyzer.analyze(sbomPath);
            } else if (gradlePath != null) {
                sourceLabel = "Gradle project " + gradlePath;
                report = analyzer.analyzeGradle(gradlePath, gradleConfig);
            } else {
                sourceLabel = pomPath.toString();
                report = analyzer.analyzePom(pomPath);
            }

            List<ReportFormat> targetFormats = formats.isEmpty()
                    ? List.of(ReportFormat.JSON, ReportFormat.MARKDOWN, ReportFormat.HTML, ReportFormat.SBOM)
                    : formats.stream().map(ReportFormat::fromString).distinct().toList();

            Map<ReportFormat, Path> written = ReportWriters.writeAll(report, outputDir, targetFormats);

            out.printf("SCA analysis completed for %s: %d scanned, %d excluded, %d findings, %d recommendations.%n",
                    sourceLabel,
                    report.scannedComponents(),
                    report.excludedComponents(),
                    report.findings().size(),
                    report.recommendations().size());

            Map<String, List<SourceUsage>> libraryUsagesByGav = new LinkedHashMap<>();
            for (VulnerabilityFinding finding : report.findings()) {
                if (!finding.sourceUsages().isEmpty()) {
                    libraryUsagesByGav.putIfAbsent(finding.affectedComponent().gav(), finding.sourceUsages());
                }
            }

            for (UpgradeRecommendation rec : report.recommendations()) {
                out.printf("  [%s] %s (%s -> %s) : %s%n",
                        rec.strategy(),
                        rec.targetGroupArtifact(),
                        rec.currentVersion(),
                        rec.recommendedVersion() != null ? rec.recommendedVersion() : "N/A",
                        rec.reason());
                Map<String, SourceUsage> merged = new LinkedHashMap<>();
                for (SourceUsage u : rec.compatibilityResult().affectedSourceUsages()) {
                    merged.put(u.filePath() + ":" + u.lineNumber() + "|" + u.symbol(), u);
                }
                for (SourceUsage u : libraryUsagesByGav.getOrDefault(rec.vulnerableComponent().gav(), List.of())) {
                    merged.putIfAbsent(u.filePath() + ":" + u.lineNumber() + "|" + u.symbol(), u);
                }
                for (SourceUsage usage : merged.values()) {
                    out.printf("      -> Used in source: %s%n", usage.toDisplayString());
                }
            }

            for (Map.Entry<ReportFormat, Path> entry : written.entrySet()) {
                out.printf("  Report (%s): %s%n", entry.getKey(), entry.getValue().toAbsolutePath());
            }

            if (failOnSeverity != null && !failOnSeverity.isBlank()) {
                Severity threshold = Severity.fromLabel(failOnSeverity);
                if (threshold != Severity.UNKNOWN) {
                    List<VulnerabilityFinding> violations = report.findings().stream()
                            .filter(f -> f.severity() != Severity.UNKNOWN && f.severity().ordinal() <= threshold.ordinal())
                            .toList();
                    if (!violations.isEmpty()) {
                        err.printf("SCA check failed: found %d vulnerability(ies) with severity >= %s. See reports in %s.%n",
                                violations.size(), threshold, outputDir.toAbsolutePath());
                        return 1;
                    }
                }
            }
            return 0;
        } catch (Exception e) {
            err.println("SCA analysis failed: " + e.getMessage());
            return 1;
        }
    }

    private static String requireValue(String[] args, int index, String flag) {
        if (index >= args.length) {
            throw new IllegalArgumentException("Missing value for option: " + flag);
        }
        return args[index];
    }

    private static void printUsage(PrintStream out) {
        out.println("""
                Usage: java -jar sca-analyzer-cli.jar [options]

                Input options (auto-detects bom.json, pom.xml, or build.gradle(.kts) if omitted):
                  --pom <path>            Analyze a Maven pom.xml directly (resolves parent/BOM/transitive tree)
                  --gradle <dir|file>     Analyze a Gradle project directly via ./gradlew (single or multi-module)
                  --gradle-config <name>  Gradle configuration to inspect (default: runtimeClasspath)
                  --sbom <path>           Analyze a CycloneDX JSON SBOM file
                  --src <dir>             Project source root to scan for library/API usages (auto-detected)

                Output & behavior options:
                  --out <dir>             Output directory for reports (default: target/sca-reports, build/reports/sca, or sca-reports)
                  --formats <csv>         Comma-separated formats: json,markdown,html,sbom (default: all)
                  --exclude <csv>         Comma-separated internal groupId prefixes to exclude
                  --repo <url>            Additional remote Maven repository URL (repeatable)
                  --fail-on <severity>    Exit with code 1 if severity >= CRITICAL|HIGH|MEDIUM|LOW
                  --no-simulation         Disable parent upgrade simulation
                  --no-compat             Disable japicmp binary compatibility verification
                  --no-cache              Disable local OSV vulnerability cache
                  --cache-dir <dir>       Custom local cache directory
                  --local-repo <dir>      Custom local Maven repository path (default: ~/.m2/repository)
                  --osv-url <url>         Custom OSV querybatch API URL
                  --skip                  Skip execution and exit 0
                """);
    }
}
