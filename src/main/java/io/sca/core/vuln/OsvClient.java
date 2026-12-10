package io.sca.core.vuln;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import io.sca.core.ScaException;
import io.sca.core.model.ComponentCoordinate;
import io.sca.core.model.Severity;
import org.apache.maven.artifact.versioning.ComparableVersion;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.OptionalDouble;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Client for querying vulnerabilities via the Google OSV API ({@code /v1/querybatch}
 * with automatic detail hydration from {@code /v1/vulns/{id}} when batch responses
 * contain minimal records).
 */
public final class OsvClient implements VulnerabilityProvider {

    private static final Logger log = LoggerFactory.getLogger(OsvClient.class);
    private static final int MAX_BATCH_SIZE = 500;
    private static final int DETAIL_FETCH_CONCURRENCY = 8;

    private final String batchUrl;
    private final String vulnDetailBaseUrl;
    private final Duration timeout;
    private final HttpClient httpClient;
    private final ObjectMapper objectMapper;

    public OsvClient(String batchUrl, Duration timeout) {
        this(
                batchUrl,
                timeout,
                HttpClient.newBuilder()
                        .connectTimeout(timeout)
                        .followRedirects(HttpClient.Redirect.NORMAL)
                        .build()
        );
    }

    OsvClient(String batchUrl, Duration timeout, HttpClient httpClient) {
        this.batchUrl = Objects.requireNonNull(batchUrl, "batchUrl must not be null").trim();
        this.vulnDetailBaseUrl = deriveDetailBaseUrl(this.batchUrl);
        this.timeout = Objects.requireNonNull(timeout, "timeout must not be null");
        this.httpClient = Objects.requireNonNull(httpClient, "httpClient must not be null");
        this.objectMapper = new ObjectMapper();
    }

    @Override
    public Map<ComponentCoordinate, List<OsvVulnerability>> queryBatch(List<ComponentCoordinate> components) {
        Objects.requireNonNull(components, "components must not be null");
        if (components.isEmpty()) {
            return Map.of();
        }

        Map<ComponentCoordinate, List<JsonNode>> rawVulnsByComponent = new LinkedHashMap<>();
        Set<String> idsNeedingDetail = new LinkedHashSet<>();

        for (int start = 0; start < components.size(); start += MAX_BATCH_SIZE) {
            int end = Math.min(start + MAX_BATCH_SIZE, components.size());
            List<ComponentCoordinate> chunk = components.subList(start, end);
            JsonNode responseRoot = executeBatchRequest(chunk);
            JsonNode resultsNode = responseRoot.path("results");

            for (int i = 0; i < chunk.size(); i++) {
                ComponentCoordinate component = chunk.get(i);
                List<JsonNode> rawVulns = new ArrayList<>();
                if (resultsNode.isArray() && i < resultsNode.size()) {
                    JsonNode vulnsNode = resultsNode.get(i).path("vulns");
                    if (vulnsNode.isArray()) {
                        for (JsonNode vulnNode : vulnsNode) {
                            rawVulns.add(vulnNode);
                            if (needsDetailHydration(vulnNode)) {
                                String id = vulnNode.path("id").asText("");
                                if (!id.isBlank()) {
                                    idsNeedingDetail.add(id);
                                }
                            }
                        }
                    }
                }
                rawVulnsByComponent.put(component, rawVulns);
            }
        }

        Map<String, JsonNode> hydratedDetails = idsNeedingDetail.isEmpty()
                ? Map.of()
                : fetchVulnerabilityDetails(idsNeedingDetail);

        Map<ComponentCoordinate, List<OsvVulnerability>> result = new LinkedHashMap<>();
        for (Map.Entry<ComponentCoordinate, List<JsonNode>> entry : rawVulnsByComponent.entrySet()) {
            ComponentCoordinate component = entry.getKey();
            List<OsvVulnerability> parsed = new ArrayList<>();
            Set<String> seenIds = new LinkedHashSet<>();
            for (JsonNode rawNode : entry.getValue()) {
                String id = rawNode.path("id").asText("");
                if (id.isBlank() || !seenIds.add(id)) {
                    continue;
                }
                JsonNode fullNode = hydratedDetails.getOrDefault(id, rawNode);
                parsed.add(parseVulnerability(fullNode, component));
            }
            result.put(component, List.copyOf(parsed));
        }

        return result;
    }

    private JsonNode executeBatchRequest(List<ComponentCoordinate> chunk) {
        ObjectNode root = objectMapper.createObjectNode();
        ArrayNode queries = root.putArray("queries");
        for (ComponentCoordinate component : chunk) {
            ObjectNode query = queries.addObject();
            ObjectNode pkg = query.putObject("package");
            pkg.put("purl", component.purl());
        }

        String requestBody;
        try {
            requestBody = objectMapper.writeValueAsString(root);
        } catch (IOException e) {
            throw new ScaException("Failed to serialize OSV querybatch request", e);
        }

        HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(batchUrl))
                .timeout(timeout)
                .header("Content-Type", "application/json")
                .header("Accept", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(requestBody, StandardCharsets.UTF_8))
                .build();

        try {
            log.debug("Sending OSV querybatch request for {} components to {}", chunk.size(), batchUrl);
            HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            if (response.statusCode() < 200 || response.statusCode() >= 300) {
                throw new ScaException("OSV querybatch API returned HTTP " + response.statusCode()
                        + ": " + truncate(response.body(), 300));
            }
            return objectMapper.readTree(response.body());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new ScaException("Interrupted while querying OSV API", e);
        } catch (IOException e) {
            throw new ScaException("Failed to communicate with OSV API (" + batchUrl + "): " + e.getMessage(), e);
        }
    }

    private Map<String, JsonNode> fetchVulnerabilityDetails(Set<String> vulnIds) {
        log.debug("Hydrating full details for {} unique OSV vulnerability IDs", vulnIds.size());
        Map<String, JsonNode> detailsById = new ConcurrentHashMap<>();
        int poolSize = Math.min(DETAIL_FETCH_CONCURRENCY, vulnIds.size());
        ExecutorService executor = Executors.newFixedThreadPool(poolSize, runnable -> {
            Thread thread = new Thread(runnable, "sca-osv-detail");
            thread.setDaemon(true);
            return thread;
        });

        try {
            List<CompletableFuture<Void>> futures = new ArrayList<>(vulnIds.size());
            for (String id : vulnIds) {
                futures.add(CompletableFuture.runAsync(() -> {
                    JsonNode detail = fetchSingleVulnerabilityDetail(id);
                    if (detail != null) {
                        detailsById.put(id, detail);
                    }
                }, executor));
            }
            CompletableFuture.allOf(futures.toArray(CompletableFuture[]::new)).join();
        } finally {
            executor.shutdownNow();
        }
        return new HashMap<>(detailsById);
    }

    private JsonNode fetchSingleVulnerabilityDetail(String id) {
        String encodedId = URLEncoder.encode(id, StandardCharsets.UTF_8);
        String detailUrl = vulnDetailBaseUrl + encodedId;
        HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(detailUrl))
                .timeout(timeout)
                .header("Accept", "application/json")
                .GET()
                .build();

        try {
            HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            if (response.statusCode() >= 200 && response.statusCode() < 300) {
                return objectMapper.readTree(response.body());
            }
            log.warn("OSV detail endpoint {} returned HTTP {}", detailUrl, response.statusCode());
            return null;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            log.warn("Interrupted while fetching OSV vulnerability detail for {}", id);
            return null;
        } catch (IOException e) {
            log.warn("Failed to fetch OSV vulnerability detail for {}: {}", id, e.getMessage());
            return null;
        }
    }

    private static boolean needsDetailHydration(JsonNode vulnNode) {
        boolean hasAffected = vulnNode.has("affected") && vulnNode.get("affected").isArray();
        boolean hasSummary = vulnNode.hasNonNull("summary") || vulnNode.hasNonNull("details");
        return !hasAffected && !hasSummary;
    }

    private OsvVulnerability parseVulnerability(JsonNode vulnNode, ComponentCoordinate component) {
        String id = vulnNode.path("id").asText();

        List<String> aliases = new ArrayList<>();
        JsonNode aliasesNode = vulnNode.path("aliases");
        if (aliasesNode.isArray()) {
            for (JsonNode alias : aliasesNode) {
                String val = alias.asText("");
                if (!val.isBlank()) {
                    aliases.add(val);
                }
            }
        }

        Double cvssScore = extractHighestCvssScore(vulnNode);
        Severity severity = resolveSeverity(vulnNode, cvssScore);
        String summary = extractSummary(vulnNode);
        List<String> fixedVersions = extractFixedVersions(vulnNode, component);
        List<String> references = extractReferences(vulnNode);

        return new OsvVulnerability(
                id,
                aliases,
                severity,
                cvssScore,
                summary,
                fixedVersions,
                references
        );
    }

    private static Double extractHighestCvssScore(JsonNode vulnNode) {
        Double highest = null;
        JsonNode severityArray = vulnNode.path("severity");
        if (severityArray.isArray()) {
            for (JsonNode item : severityArray) {
                String scoreStr = item.path("score").asText("");
                OptionalDouble parsed = CvssV3Calculator.calculateBaseScore(scoreStr);
                if (parsed.isPresent()) {
                    double val = parsed.getAsDouble();
                    if (highest == null || val > highest) {
                        highest = val;
                    }
                }
            }
        }
        return highest;
    }

    private static Severity resolveSeverity(JsonNode vulnNode, Double cvssScore) {
        if (cvssScore != null) {
            return Severity.fromCvssScore(cvssScore);
        }
        String dbSeverity = vulnNode.path("database_specific").path("severity").asText("");
        if (!dbSeverity.isBlank()) {
            return Severity.fromLabel(dbSeverity);
        }
        return Severity.UNKNOWN;
    }

    private static String extractSummary(JsonNode vulnNode) {
        String summary = vulnNode.path("summary").asText("");
        if (!summary.isBlank()) {
            return summary.trim();
        }
        String details = vulnNode.path("details").asText("");
        if (!details.isBlank()) {
            String firstLine = details.trim().split("\\R", 2)[0].trim();
            return truncate(firstLine, 240);
        }
        return "";
    }

    private static List<String> extractFixedVersions(JsonNode vulnNode, ComponentCoordinate component) {
        JsonNode affectedArray = vulnNode.path("affected");
        if (!affectedArray.isArray()) {
            return List.of();
        }

        Set<String> matchedFixed = new LinkedHashSet<>();
        Set<String> fallbackMavenFixed = new LinkedHashSet<>();

        for (JsonNode affected : affectedArray) {
            JsonNode pkg = affected.path("package");
            String ecosystem = pkg.path("ecosystem").asText("");
            String name = pkg.path("name").asText("");
            String purl = pkg.path("purl").asText("");

            boolean isMaven = ecosystem.isBlank() || "maven".equalsIgnoreCase(ecosystem);
            if (!isMaven) {
                continue;
            }

            boolean matchesComponent = name.equalsIgnoreCase(component.groupArtifact())
                    || purl.startsWith("pkg:maven/" + component.groupId() + "/" + component.artifactId());

            JsonNode ranges = affected.path("ranges");
            if (!ranges.isArray()) {
                continue;
            }
            for (JsonNode range : ranges) {
                JsonNode events = range.path("events");
                if (!events.isArray()) {
                    continue;
                }
                for (JsonNode event : events) {
                    String fixed = event.path("fixed").asText("");
                    if (!fixed.isBlank()) {
                        if (matchesComponent) {
                            matchedFixed.add(fixed.trim());
                        } else {
                            fallbackMavenFixed.add(fixed.trim());
                        }
                    }
                }
            }
        }

        Set<String> chosen = matchedFixed.isEmpty() ? fallbackMavenFixed : matchedFixed;
        List<String> sorted = new ArrayList<>(chosen);
        sorted.sort(Comparator.comparing(ComparableVersion::new));
        return List.copyOf(sorted);
    }

    private static List<String> extractReferences(JsonNode vulnNode) {
        Set<String> urls = new LinkedHashSet<>();
        JsonNode refs = vulnNode.path("references");
        if (refs.isArray()) {
            for (JsonNode ref : refs) {
                String url = ref.path("url").asText("");
                if (!url.isBlank()) {
                    urls.add(url.trim());
                }
            }
        }
        return List.copyOf(urls);
    }

    private static String deriveDetailBaseUrl(String batchUrl) {
        String normalized = batchUrl.endsWith("/")
                ? batchUrl.substring(0, batchUrl.length() - 1)
                : batchUrl;
        if (normalized.endsWith("/querybatch")) {
            return normalized.substring(0, normalized.length() - "/querybatch".length()) + "/vulns/";
        }
        int lastSlash = normalized.lastIndexOf('/');
        if (lastSlash > 0) {
            return normalized.substring(0, lastSlash) + "/vulns/";
        }
        return "https://api.osv.dev/v1/vulns/";
    }

    private static String truncate(String text, int maxLength) {
        if (text == null || text.length() <= maxLength) {
            return text == null ? "" : text;
        }
        return text.substring(0, maxLength - 3) + "...";
    }
}
