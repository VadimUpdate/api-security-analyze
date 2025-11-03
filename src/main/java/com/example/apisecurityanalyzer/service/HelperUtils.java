package com.example.apisecurityanalyzer.service;

import com.example.apisecurityanalyzer.model.Issue;
import com.example.apisecurityanalyzer.model.Severity;
import io.swagger.v3.oas.models.Operation;
import io.swagger.v3.oas.models.PathItem;
import io.swagger.v3.oas.models.parameters.Parameter;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/**
 * Утилиты, совместимые с Kotlin-версией: de-dup issues, helpers для JSON, простые heuristics.
 */
public final class HelperUtils {

    private static final ObjectMapper mapper = new ObjectMapper();
    private static final Random RANDOM = new Random();
    private static final Pattern TRAILING_ID_PATTERN = Pattern.compile(".*/\\d+$");

    private HelperUtils() {}

    public static void addIfNotDuplicate(List<Issue> issues, Issue i) {
        if (i == null) return;
        boolean exists = issues.stream().anyMatch(it ->
                Objects.equals(it.getType(), i.getType()) &&
                        Objects.equals(it.getPath(), i.getPath()) &&
                        Objects.equals(it.getMethod(), i.getMethod())
        );
        if (!exists) issues.add(i);
    }

    public static void addNetworkIssue(List<Issue> issues, String url, String method, String title, String details) {
        addIfNotDuplicate(issues, new Issue(
                "NETWORK_ERROR",
                Severity.HIGH,
                title != null ? title : "NETWORK_ERROR",
                url,
                method,
                details
        ));
    }

    public static Map<String, Operation> extractOperations(PathItem pathItem) {
        if (pathItem == null) return Collections.emptyMap();
        Map<String, Operation> m = new LinkedHashMap<>();
        if (pathItem.getGet() != null) m.put("GET", pathItem.getGet());
        if (pathItem.getPost() != null) m.put("POST", pathItem.getPost());
        if (pathItem.getPut() != null) m.put("PUT", pathItem.getPut());
        if (pathItem.getDelete() != null) m.put("DELETE", pathItem.getDelete());
        if (pathItem.getPatch() != null) m.put("PATCH", pathItem.getPatch());
        if (pathItem.getHead() != null) m.put("HEAD", pathItem.getHead());
        if (pathItem.getOptions() != null) m.put("OPTIONS", pathItem.getOptions());
        return m;
    }

    public static List<Parameter> combineParameters(PathItem pathItem, Operation operation) {
        List<Parameter> combined = new ArrayList<>();
        if (pathItem != null && pathItem.getParameters() != null) combined.addAll(pathItem.getParameters());
        if (operation != null && operation.getParameters() != null) combined.addAll(operation.getParameters());
        return combined;
    }

    /**
     * Заменяет path параметры {id} на случайные числовые значения (1..99).
     */
    public static String buildUrlFromPath(String base, String template, List<Parameter> params) {
        String u = template == null ? "" : template;
        if (params != null) {
            for (Parameter p : params) {
                if ("path".equalsIgnoreCase(p.getIn()) && p.getName() != null) {
                    String placeholder = "{" + p.getName() + "}";
                    if (u.contains(placeholder)) {
                        u = u.replace(placeholder, Integer.toString(1 + RANDOM.nextInt(98)));
                    }
                }
            }
        }
        String trimmedBase = (base == null) ? "" : base.replaceAll("/+$", "");
        return trimmedBase + u;
    }

    public static boolean containsSensitiveField(String body) {
        if (body == null || body.isBlank()) return false;
        List<String> keywords = Arrays.asList("password", "secret", "token", "apiKey", "ssn");
        String lower = body.toLowerCase(Locale.ROOT);
        for (String k : keywords) if (lower.contains(k)) return true;
        return false;
    }

    public static void checkIDOR(String url, String method, List<Issue> issues, String clientId, String clientSecret) {
        if (url != null && TRAILING_ID_PATTERN.matcher(url).matches()) {
            addIfNotDuplicate(issues, new Issue(
                    "IDOR",
                    Severity.HIGH,
                    "Возможный IDOR через числовой ID в URL",
                    url,
                    method,
                    null
            ));
        }
    }

    public static void checkBrokenAuth(Object clientOrProvider, String url, String method, List<Issue> issues) {
        // Заглушка — можно интегрировать дополнительные проверки (401/403 patterns) здесь
    }

    public static boolean checkTargetReachable(Object clientOrProvider, String targetUrl, Set<String> paths, List<Issue> issues) {
        // Простая реализация: считаем reachable, но можно вызывать ClientProvider и пытаться сделать /health
        return true;
    }

    public static void runGlobalChecks(Object clientOrProvider, String targetUrl, List<Issue> issues) {
        // Заглушка: можно вызвать ClientProvider и проверять /swagger, /.well-known, /health и т.д.
    }

    public static void checkSensitiveFields(String body, String url, String method, List<Issue> issues) {
        if (body == null || body.isBlank()) return;
        List<String> sensitiveKeys = List.of("password","token","secret","ssn","creditCard","dob");
        try {
            JsonNode json = mapper.readTree(body);
            traverseJson(json, sensitiveKeys, url, method, issues);
        } catch (Exception ignored) {}
    }

    private static void traverseJson(JsonNode node, List<String> sensitiveKeys, String url, String method, List<Issue> issues) {
        if (node.isObject()) {
            Iterator<Map.Entry<String, JsonNode>> fields = node.fields();
            while (fields.hasNext()) {
                Map.Entry<String, JsonNode> entry = fields.next();
                String key = entry.getKey();
                if (sensitiveKeys.stream().anyMatch(k -> key.toLowerCase(Locale.ROOT).contains(k.toLowerCase(Locale.ROOT)))) {
                    addIfNotDuplicate(issues, new Issue(
                            "EXCESSIVE_DATA_EXPOSURE",
                            Severity.HIGH,
                            "Ответ содержит чувствительное поле: " + key,
                            url,
                            method,
                            key
                    ));
                }
                traverseJson(entry.getValue(), sensitiveKeys, url, method, issues);
            }
        } else if (node.isArray()) {
            for (JsonNode n : node) traverseJson(n, sensitiveKeys, url, method, issues);
        }
    }

    public static Map<String, Long> countByType(List<Issue> issues) {
        return issues.stream().collect(Collectors.groupingBy(Issue::getType, Collectors.counting()));
    }

    public static String encode(String s) {
        return URLEncoder.encode(s == null ? "" : s, StandardCharsets.UTF_8);
    }
}
