package io.sca.core.resolver;

import io.sca.core.ScaConfig;
import io.sca.core.compat.BinaryCompatibilityChecker;
import io.sca.core.compat.SourceUsageScanner;
import io.sca.core.model.CompatibilityResult;
import io.sca.core.model.ComponentCoordinate;
import io.sca.core.model.DependencyType;
import io.sca.core.model.UpgradeRecommendation;
import io.sca.core.model.UpgradeStrategy;
import io.sca.core.model.VulnerabilityFinding;
import io.sca.core.vuln.OsvVulnerability;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Function;

/**
 * Stage 3 orchestrator that determines the safest verified upgrade path for each vulnerable component:
 * <ol>
 *     <li><b>Priority 1 ({@link UpgradeStrategy#UPGRADE_PARENT}):</b> For transitive dependencies {@code B},
 *     simulates newer same-major versions of direct root parent {@code A} using Maven Resolver to find
 *     the closest version of {@code A} that naturally pulls in a same-major, OSV-clean version of {@code B}
 *     (or removes {@code B}) while {@code A} itself is also OSV-clean.</li>
 *     <li><b>Priority 2 ({@link UpgradeStrategy#OVERRIDE_SAFE} / {@link UpgradeStrategy#OVERRIDE_BREAKING_WARNING}):</b>
 *     When {@code B} is a direct dependency or no same-major simulated version of {@code A} cleanly fixes {@code B},
 *     selects the minimal OSV-clean version of {@code B} (same-major Patch/Minor first), runs {@code japicmp}
 *     bytecode compatibility verification, and enriches all reported breaking changes with concrete project
 *     source references without dropping any findings or breaking changes.</li>
 * </ol>
 */
public final class UpgradeAdvisor {

    private static final Logger log = LoggerFactory.getLogger(UpgradeAdvisor.class);
    private static final int MAX_DIRECT_CANDIDATES_TO_VERIFY = 15;

    private final ScaConfig config;
    private final ArtifactResolver artifactResolver;
    private final BinaryCompatibilityChecker compatibilityChecker;
    private final Function<List<ComponentCoordinate>, Map<ComponentCoordinate, List<OsvVulnerability>>> candidateVulnerabilityLookup;
    private final SourceUsageScanner sourceUsageScanner;

    public UpgradeAdvisor(
            ScaConfig config,
            ArtifactResolver artifactResolver,
            BinaryCompatibilityChecker compatibilityChecker
    ) {
        this(config, artifactResolver, compatibilityChecker, candidates -> Map.of(), null);
    }

    public UpgradeAdvisor(
            ScaConfig config,
            ArtifactResolver artifactResolver,
            BinaryCompatibilityChecker compatibilityChecker,
            Function<List<ComponentCoordinate>, Map<ComponentCoordinate, List<OsvVulnerability>>> candidateVulnerabilityLookup
    ) {
        this(config, artifactResolver, compatibilityChecker, candidateVulnerabilityLookup, null);
    }

    public UpgradeAdvisor(
            ScaConfig config,
            ArtifactResolver artifactResolver,
            BinaryCompatibilityChecker compatibilityChecker,
            Function<List<ComponentCoordinate>, Map<ComponentCoordinate, List<OsvVulnerability>>> candidateVulnerabilityLookup,
            SourceUsageScanner sourceUsageScanner
    ) {
        this.config = Objects.requireNonNull(config, "config must not be null");
        this.artifactResolver = Objects.requireNonNull(artifactResolver, "artifactResolver must not be null");
        this.compatibilityChecker = Objects.requireNonNull(compatibilityChecker, "compatibilityChecker must not be null");
        this.candidateVulnerabilityLookup = Objects.requireNonNull(
                candidateVulnerabilityLookup,
                "candidateVulnerabilityLookup must not be null"
        );
        this.sourceUsageScanner = sourceUsageScanner != null
                ? sourceUsageScanner
                : new SourceUsageScanner(config.projectSourceRoot());
    }

    public List<UpgradeRecommendation> recommend(List<VulnerabilityFinding> findings) {
        Objects.requireNonNull(findings, "findings must not be null");
        if (findings.isEmpty()) {
            return List.of();
        }

        // Group findings by vulnerable component GAV so multiple CVEs on the same artifact get one cohesive recommendation
        Map<String, List<VulnerabilityFinding>> groupedByGav = new LinkedHashMap<>();
        for (VulnerabilityFinding finding : findings) {
            groupedByGav.computeIfAbsent(finding.affectedComponent().gav(), k -> new ArrayList<>())
                    .add(finding);
        }

        List<UpgradeRecommendation> recommendations = new ArrayList<>();
        for (List<VulnerabilityFinding> componentFindings : groupedByGav.values()) {
            recommendations.addAll(recommendForComponent(componentFindings));
        }
        return List.copyOf(recommendations);
    }

    private List<UpgradeRecommendation> recommendForComponent(List<VulnerabilityFinding> componentFindings) {
        VulnerabilityFinding primary = componentFindings.get(0);
        ComponentCoordinate vulnerable = primary.affectedComponent();
        List<String> vulnIds = componentFindings.stream()
                .map(VulnerabilityFinding::displayId)
                .distinct()
                .toList();

        List<List<String>> allFixedLists = componentFindings.stream()
                .map(VulnerabilityFinding::fixedVersions)
                .toList();

        Optional<String> minimumSafeOpt = VersionUtils.computeMinimumSafeVersion(vulnerable.version(), allFixedLists);
        if (minimumSafeOpt.isEmpty()) {
            return List.of(new UpgradeRecommendation(
                    UpgradeStrategy.NO_FIX_AVAILABLE,
                    vulnerable,
                    vulnerable.version(),
                    null,
                    vulnerable,
                    false,
                    CompatibilityResult.notChecked("No patched version found in vulnerability advisory"),
                    "No fixed version strictly greater than " + vulnerable.version() + " was reported by OSV.",
                    vulnIds
            ));
        }

        String minimumSafeVersion = minimumSafeOpt.get();

        // Priority 1: Simulate upgrading direct root parent(s) A within the same major version line
        if (config.simulationEnabled()
                && primary.dependencyType() == DependencyType.TRANSITIVE
                && !primary.rootParents().isEmpty()) {
            List<UpgradeRecommendation> parentUpgrades = tryParentUpgradeSimulation(
                    vulnerable,
                    minimumSafeVersion,
                    primary.rootParents(),
                    vulnIds
            );
            if (!parentUpgrades.isEmpty()) {
                return parentUpgrades;
            }
        }

        // Priority 2: Direct override/upgrade on B + OSV clean verification + bytecode compatibility verification
        return List.of(buildDirectOverrideRecommendation(vulnerable, minimumSafeVersion, vulnIds));
    }

    private List<UpgradeRecommendation> tryParentUpgradeSimulation(
            ComponentCoordinate vulnerable,
            String minimumSafeVersion,
            List<ComponentCoordinate> rootParents,
            List<String> vulnIds
    ) {
        List<UpgradeRecommendation> matchedParentRecommendations = new ArrayList<>();

        for (ComponentCoordinate parent : rootParents) {
            Optional<ParentSimulationMatch> matchOpt = findClosestSafeParentVersion(
                    parent,
                    vulnerable,
                    minimumSafeVersion
            );
            if (matchOpt.isEmpty()) {
                log.debug("Parent {} cannot cleanly remediate {} within the same major line; falling back to direct override",
                        parent.gav(), vulnerable.gav());
                return List.of();
            }

            ParentSimulationMatch match = matchOpt.get();
            CompatibilityResult compatResult = verifyCompatibilityIfEnabled(
                    parent,
                    parent.withVersion(match.parentVersion())
            );
            boolean binaryCompatible = !compatResult.checked() || compatResult.binaryCompatible();

            String reason;
            if (match.resolvedVulnerableVersion() == null) {
                reason = String.format(
                        "Upgrading direct parent %s (%s -> %s) removes transitive dependency %s.",
                        parent.groupArtifact(), parent.version(), match.parentVersion(), vulnerable.groupArtifact()
                );
            } else {
                reason = String.format(
                        "Upgrading direct parent %s (%s -> %s) transitively resolves %s to verified safe version %s (>= %s).",
                        parent.groupArtifact(), parent.version(), match.parentVersion(),
                        vulnerable.groupArtifact(), match.resolvedVulnerableVersion(), minimumSafeVersion
                );
            }

            matchedParentRecommendations.add(new UpgradeRecommendation(
                    UpgradeStrategy.UPGRADE_PARENT,
                    parent,
                    parent.version(),
                    match.parentVersion(),
                    vulnerable,
                    binaryCompatible,
                    compatResult,
                    reason,
                    vulnIds
            ));
        }

        return matchedParentRecommendations;
    }

    private Optional<ParentSimulationMatch> findClosestSafeParentVersion(
            ComponentCoordinate parent,
            ComponentCoordinate vulnerable,
            String minimumSafeVersion
    ) {
        List<String> available = artifactResolver.listAvailableVersions(
                parent.groupId(), parent.artifactId(), parent.version());
        if (available.isEmpty()) {
            return Optional.empty();
        }

        List<String> sameMajorAvailable = available.stream()
                .filter(v -> !VersionUtils.isMajorUpgrade(parent.version(), v))
                .toList();
        if (sameMajorAvailable.isEmpty()) {
            return Optional.empty();
        }

        Map<String, List<String>> byMinorLine = new LinkedHashMap<>();
        for (String version : sameMajorAvailable) {
            byMinorLine.computeIfAbsent(VersionUtils.majorMinorKey(version), k -> new ArrayList<>())
                    .add(version);
        }

        int budget = config.maxCandidateVersionsToSimulate();
        int simulationsUsed = 0;

        for (List<String> lineVersions : byMinorLine.values()) {
            if (simulationsUsed >= budget) {
                break;
            }
            int lastIdx = lineVersions.size() - 1;
            String probeVersion = lineVersions.get(lastIdx);
            simulationsUsed++;

            Optional<ParentSimulationMatch> probeMatch = simulateParentVersion(
                    parent, probeVersion, vulnerable, minimumSafeVersion);
            if (probeMatch.isEmpty()) {
                continue;
            }

            ParentSimulationMatch bestMatch = probeMatch.get();
            int low = 0;
            int high = lastIdx - 1;
            while (low <= high && simulationsUsed < budget) {
                int mid = (low + high) >>> 1;
                String midVersion = lineVersions.get(mid);
                simulationsUsed++;

                Optional<ParentSimulationMatch> midMatch = simulateParentVersion(
                        parent, midVersion, vulnerable, minimumSafeVersion);
                if (midMatch.isPresent()) {
                    bestMatch = midMatch.get();
                    high = mid - 1;
                } else {
                    low = mid + 1;
                }
            }
            return Optional.of(bestMatch);
        }

        return Optional.empty();
    }

    private Optional<ParentSimulationMatch> simulateParentVersion(
            ComponentCoordinate parent,
            String candidateParentVersion,
            ComponentCoordinate vulnerable,
            String minimumSafeVersion
    ) {
        if (VersionUtils.isMajorUpgrade(parent.version(), candidateParentVersion)) {
            return Optional.empty();
        }

        ComponentCoordinate candidateParent = parent.withVersion(candidateParentVersion);
        Map<String, String> resolvedDeps = artifactResolver.resolveTransitiveDependencies(candidateParent);
        if (resolvedDeps.isEmpty()) {
            return Optional.empty();
        }

        String resolvedTargetVersion = resolvedDeps.get(vulnerable.groupArtifact());
        if (resolvedTargetVersion == null) {
            if (!areAllClean(List.of(candidateParent))) {
                log.debug("Rejecting parent candidate {} because it has known OSV vulnerabilities", candidateParent.gav());
                return Optional.empty();
            }
            return Optional.of(new ParentSimulationMatch(candidateParentVersion, null));
        }

        if (VersionUtils.isMajorUpgrade(vulnerable.version(), resolvedTargetVersion)) {
            log.debug("Rejecting parent candidate {} because resolved {} ({}) crosses major version from {}",
                    candidateParent.gav(), vulnerable.groupArtifact(), resolvedTargetVersion, vulnerable.version());
            return Optional.empty();
        }

        if (!VersionUtils.isGreaterThanOrEqual(resolvedTargetVersion, minimumSafeVersion)) {
            return Optional.empty();
        }

        ComponentCoordinate resolvedTarget = vulnerable.withVersion(resolvedTargetVersion);
        if (!areAllClean(List.of(candidateParent, resolvedTarget))) {
            log.debug("Rejecting parent candidate {} -> {} because OSV still reports vulnerabilities on candidate",
                    candidateParent.gav(), resolvedTarget.gav());
            return Optional.empty();
        }

        return Optional.of(new ParentSimulationMatch(candidateParentVersion, resolvedTargetVersion));
    }

    private UpgradeRecommendation buildDirectOverrideRecommendation(
            ComponentCoordinate vulnerable,
            String minimumSafeVersion,
            List<String> vulnIds
    ) {
        Optional<String> cleanCandidateOpt = selectBestDirectCandidateVersion(vulnerable, minimumSafeVersion);
        if (cleanCandidateOpt.isEmpty()) {
            return new UpgradeRecommendation(
                    UpgradeStrategy.NO_FIX_AVAILABLE,
                    vulnerable,
                    vulnerable.version(),
                    null,
                    vulnerable,
                    false,
                    CompatibilityResult.notChecked("No vulnerability-free candidate version found"),
                    String.format(
                            "Candidate version(s) >= %s for %s still have known vulnerabilities in OSV; no clean release found.",
                            minimumSafeVersion, vulnerable.groupArtifact()
                    ),
                    vulnIds
            );
        }

        String candidateVersion = cleanCandidateOpt.get();
        boolean majorUpgrade = VersionUtils.isMajorUpgrade(vulnerable.version(), candidateVersion);
        CompatibilityResult compatResult = verifyCompatibilityIfEnabled(
                vulnerable,
                vulnerable.withVersion(candidateVersion)
        );

        UpgradeStrategy strategy;
        boolean binaryCompatible;
        String reason;

        if (!compatResult.checked()) {
            binaryCompatible = false;
            if (majorUpgrade) {
                strategy = UpgradeStrategy.OVERRIDE_BREAKING_WARNING;
                reason = String.format(
                        "Direct upgrade %s (%s -> %s) crosses a major version boundary; %s.",
                        vulnerable.groupArtifact(), vulnerable.version(), candidateVersion, compatResult.summary()
                );
            } else {
                strategy = UpgradeStrategy.OVERRIDE_UNVERIFIED;
                reason = String.format(
                        "Direct upgrade %s (%s -> %s) resolves vulnerabilities; %s.",
                        vulnerable.groupArtifact(), vulnerable.version(), candidateVersion, compatResult.summary()
                );
            }
        } else if (compatResult.binaryCompatible() && compatResult.breakingChanges().isEmpty() && !majorUpgrade) {
            strategy = UpgradeStrategy.OVERRIDE_SAFE;
            binaryCompatible = true;
            reason = String.format(
                    "Direct upgrade/override %s (%s -> %s) passed OSV re-check and japicmp binary compatibility verification with no breaking changes.",
                    vulnerable.groupArtifact(), vulnerable.version(), candidateVersion
            );
        } else {
            strategy = UpgradeStrategy.OVERRIDE_BREAKING_WARNING;
            binaryCompatible = compatResult.binaryCompatible();
            String detail = majorUpgrade && compatResult.breakingChanges().isEmpty()
                    ? "major version upgrade detected"
                    : compatResult.summary();
            reason = String.format(
                    "Direct upgrade/override %s (%s -> %s) fixes vulnerabilities but carries breaking change risk (%s).",
                    vulnerable.groupArtifact(), vulnerable.version(), candidateVersion, detail
            );
        }

        return new UpgradeRecommendation(
                strategy,
                vulnerable,
                vulnerable.version(),
                candidateVersion,
                vulnerable,
                binaryCompatible,
                compatResult,
                reason,
                vulnIds
        );
    }

    private Optional<String> selectBestDirectCandidateVersion(ComponentCoordinate vulnerable, String minimumSafeVersion) {
        if (!VersionUtils.isPreRelease(minimumSafeVersion)) {
            ComponentCoordinate directCandidate = vulnerable.withVersion(minimumSafeVersion);
            if (areAllClean(List.of(directCandidate))) {
                return Optional.of(minimumSafeVersion);
            }
            log.debug("Direct candidate {} still has OSV vulnerabilities; searching newer releases", directCandidate.gav());
        }

        List<String> available = artifactResolver.listAvailableVersions(
                vulnerable.groupId(), vulnerable.artifactId(), vulnerable.version());
        List<String> qualifying = available.stream()
                .filter(v -> VersionUtils.isGreaterThanOrEqual(v, minimumSafeVersion))
                .toList();

        if (qualifying.isEmpty()) {
            return areAllClean(List.of(vulnerable.withVersion(minimumSafeVersion)))
                    ? Optional.of(minimumSafeVersion)
                    : Optional.empty();
        }

        List<String> orderedCandidates = new ArrayList<>();
        for (String v : qualifying) {
            if (!VersionUtils.isMajorUpgrade(vulnerable.version(), v)) {
                orderedCandidates.add(v);
            }
        }
        for (String v : qualifying) {
            if (VersionUtils.isMajorUpgrade(vulnerable.version(), v)) {
                orderedCandidates.add(v);
            }
        }

        List<String> capped = orderedCandidates.size() > MAX_DIRECT_CANDIDATES_TO_VERIFY
                ? orderedCandidates.subList(0, MAX_DIRECT_CANDIDATES_TO_VERIFY)
                : orderedCandidates;

        List<ComponentCoordinate> coords = capped.stream()
                .map(vulnerable::withVersion)
                .toList();
        Map<ComponentCoordinate, List<OsvVulnerability>> checked = lookupCandidateVulnerabilities(coords);

        for (ComponentCoordinate coord : coords) {
            if (checked.getOrDefault(coord, List.of()).isEmpty()) {
                return Optional.of(coord.version());
            }
        }
        return Optional.empty();
    }

    private boolean areAllClean(List<ComponentCoordinate> candidates) {
        Map<ComponentCoordinate, List<OsvVulnerability>> results = lookupCandidateVulnerabilities(candidates);
        for (ComponentCoordinate candidate : candidates) {
            List<OsvVulnerability> vulns = results.getOrDefault(candidate, List.of());
            if (!vulns.isEmpty()) {
                return false;
            }
        }
        return true;
    }

    private Map<ComponentCoordinate, List<OsvVulnerability>> lookupCandidateVulnerabilities(
            List<ComponentCoordinate> candidates
    ) {
        try {
            Map<ComponentCoordinate, List<OsvVulnerability>> result = candidateVulnerabilityLookup.apply(candidates);
            return result != null ? result : Map.of();
        } catch (Exception e) {
            log.warn("OSV re-verification for upgrade candidates failed ({}); proceeding without re-check",
                    e.getMessage());
            return Map.of();
        }
    }

    private CompatibilityResult verifyCompatibilityIfEnabled(
            ComponentCoordinate oldArtifact,
            ComponentCoordinate newArtifact
    ) {
        if (!config.compatibilityCheckEnabled()) {
            return CompatibilityResult.notChecked("Binary compatibility verification is disabled");
        }
        Optional<Path> oldJar = artifactResolver.resolveJar(oldArtifact);
        if (oldJar.isEmpty()) {
            return CompatibilityResult.notChecked("Could not download current JAR: " + oldArtifact.gav());
        }
        Optional<Path> newJar = artifactResolver.resolveJar(newArtifact);
        if (newJar.isEmpty()) {
            return CompatibilityResult.notChecked("Could not download candidate JAR: " + newArtifact.gav());
        }
        CompatibilityResult raw = compatibilityChecker.check(
                oldJar.get(), oldArtifact.version(),
                newJar.get(), newArtifact.version()
        );
        return sourceUsageScanner.enrichCompatibilityResult(raw, oldArtifact.version(), newArtifact.version());
    }

    private record ParentSimulationMatch(String parentVersion, String resolvedVulnerableVersion) {
    }
}
