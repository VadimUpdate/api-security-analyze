package com.example.apisecurityanalyzer.service;

import com.example.apisecurityanalyzer.model.Issue;
import com.example.apisecurityanalyzer.model.ScanReport;
import com.example.apisecurityanalyzer.model.Severity;
import com.example.apisecurityanalyzer.plugin.BuiltinCheckersPlugin;
import com.example.apisecurityanalyzer.plugin.PluginRegistry;
import io.swagger.v3.oas.models.OpenAPI;
import io.swagger.v3.oas.models.PathItem;
import io.swagger.v3.oas.models.Operation;
import io.swagger.v3.parser.OpenAPIV3Parser;
import io.swagger.v3.parser.core.models.SwaggerParseResult;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.net.ConnectException;
import java.net.SocketException;
import java.net.SocketTimeoutException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.*;

@Service
public class ApiScanService {

    private static final Logger log = LoggerFactory.getLogger(ApiScanService.class);

    private final HttpClient client;
    private final ClientProvider clientProvider;
    private volatile String authToken = null;
    private final Object tokenLock = new Object();

    public ApiScanService() {
        this(HttpClient.newBuilder().version(HttpClient.Version.HTTP_2).build(), new ClientProvider());
    }

    public ApiScanService(HttpClient client, ClientProvider clientProvider) {
        this.client = client;
        this.clientProvider = clientProvider;
    }

    @FunctionalInterface
    public interface RequestConfigurator {
        void configure(HttpRequest.Builder builder) throws Exception;
    }

    public HttpResponse<String> performRequestWithAuth(String method,
                                                       String url,
                                                       String authClientId,
                                                       String authClientSecret,
                                                       RequestConfigurator configurator,
                                                       List<Issue> issues) throws Exception {
        try {
            return doRequest(authToken, method, url, configurator);
        } catch (Exception e) {
            String msg = e.getMessage() != null ? e.getMessage() : "";
            if (msg.contains("401") || msg.toLowerCase().contains("unauthorized")) {
                synchronized (tokenLock) {
                    String newToken = obtainBearerTokenFromSpecOrFallback(url, authClientId, authClientSecret, issues);
                    if (newToken != null && !newToken.isBlank()) {
                        authToken = newToken;
                    }
                }
                return doRequest(authToken, method, url, configurator);
            } else {
                throw e;
            }
        }
    }

    private HttpResponse<String> doRequest(String token,
                                           String method,
                                           String url,
                                           RequestConfigurator configurator) throws Exception {
        HttpRequest.Builder builder = HttpRequest.newBuilder()
                .uri(new URI(url))
                .header("User-Agent", "ApiSecurityAnalyzer/Java");

        if (configurator != null) configurator.configure(builder);
        if (token != null && !token.isEmpty()) builder.header("Authorization", "Bearer " + token);

        switch (method.toUpperCase()) {
            case "GET" -> builder.GET();
            case "POST" -> builder.POST(HttpRequest.BodyPublishers.noBody());
            case "PUT" -> builder.PUT(HttpRequest.BodyPublishers.noBody());
            case "PATCH" -> builder.method("PATCH", HttpRequest.BodyPublishers.noBody());
            case "DELETE" -> builder.DELETE();
            case "HEAD" -> builder.method("HEAD", HttpRequest.BodyPublishers.noBody());
            case "OPTIONS" -> builder.method("OPTIONS", HttpRequest.BodyPublishers.noBody());
            default -> builder.GET();
        }

        HttpRequest req = builder.build();
        return client.send(req, HttpResponse.BodyHandlers.ofString());
    }

    public String obtainBearerTokenFromSpecOrFallback(String baseUrlCandidate,
                                                      String clientId,
                                                      String clientSecret,
                                                      List<Issue> issues) {
        try {
            if (baseUrlCandidate == null) return null;
            String tokenUrl = baseUrlCandidate.replaceAll("/+$", "") + "/oauth/token";
            String body = clientProvider.get(tokenUrl);
            if (body != null && body.contains("access_token")) {
                int start = body.indexOf("access_token");
                int sp = body.indexOf(":", start);
                if (sp > 0) {
                    int quote = body.indexOf("\"", sp);
                    if (quote >= 0) {
                        int end = body.indexOf("\"", quote + 1);
                        if (end > quote) return body.substring(quote + 1, end);
                    }
                }
            }
        } catch (Exception e) {
            issues.add(new Issue("TOKEN_ERROR", Severity.HIGH,
                    "Не удалось получить токен: " + e.getMessage(), baseUrlCandidate, "POST", null));
        }
        return null;
    }

    public void setAuthToken(String token) { this.authToken = token; }
    public String getAuthToken() { return this.authToken; }

    public ScanReport runScan(String specUrl,
                              String targetUrl,
                              int maxConcurrency,
                              int politenessDelayMs,
                              String authClientId,
                              String authClientSecret,
                              boolean enableFuzz) {

        List<Issue> issues = new ArrayList<>();
        String specText;

        try {
            specText = clientProvider.get(specUrl);
        } catch (Exception e) {
            issues.add(new Issue("SPEC_LOAD_ERROR", Severity.HIGH,
                    "Не удалось загрузить спецификацию: " + e.getMessage(), specUrl, "GET", null));
            return new ScanReport(specUrl, targetUrl, null, 0, null, issues);
        }

        OpenAPI openAPI;
        try {
            SwaggerParseResult spr = new OpenAPIV3Parser().readContents(specText, null, null);
            openAPI = spr.getOpenAPI();
            if (openAPI == null) {
                issues.add(new Issue("SPEC_PARSE_ERROR", Severity.HIGH,
                        "Ошибка парсинга спецификации: " + String.join("; ", spr.getMessages()),
                        specUrl, "GET", null));
                return new ScanReport(specUrl, targetUrl, null, 0, null, issues);
            }
        } catch (Exception e) {
            issues.add(new Issue("SPEC_PARSE_ERROR", Severity.HIGH,
                    "Ошибка парсинга спецификации: " + e.getMessage(), specUrl, "GET", null));
            return new ScanReport(specUrl, targetUrl, null, 0, null, issues);
        }

        Map<String, PathItem> pathsMap = openAPI.getPaths() != null ? openAPI.getPaths() : Collections.emptyMap();

        int totalEndpoints = pathsMap.entrySet().stream()
                .mapToInt(e -> HelperUtils.extractOperations(e.getValue()).size())
                .sum();

        if (authClientId != null && !authClientId.isBlank() && authClientSecret != null && !authClientSecret.isBlank()) {
            String t = obtainBearerTokenFromSpecOrFallback(targetUrl, authClientId, authClientSecret, issues);
            if (t != null && !t.isBlank()) this.authToken = t;
            else issues.add(new Issue("AUTH_TOKEN_FAIL", Severity.HIGH, "Не удалось получить токен автоматически", targetUrl, "POST", null));
        }

        if (!checkTargetReachable(targetUrl, issues)) {
            return new ScanReport(specUrl, targetUrl, null, totalEndpoints, null, issues);
        }

        PluginRegistry pluginRegistry = new PluginRegistry();
        pluginRegistry.register(new BuiltinCheckersPlugin(this));

        ExecutorService executor = Executors.newFixedThreadPool(Math.max(1, maxConcurrency));
        Semaphore semaphore = new Semaphore(maxConcurrency);
        List<CompletableFuture<Void>> futures = new ArrayList<>();

        for (Map.Entry<String, PathItem> entry : pathsMap.entrySet()) {
            String pathTemplate = entry.getKey();
            PathItem pathItem = entry.getValue();
            Map<String, Operation> operations = HelperUtils.extractOperations(pathItem);

            for (Map.Entry<String, Operation> opEntry : operations.entrySet()) {
                String method = opEntry.getKey();
                Operation operation = opEntry.getValue();
                if (operation == null) continue;

                String testUrl;
                try {
                    testUrl = HelperUtils.buildUrlFromPath(targetUrl, pathTemplate, HelperUtils.combineParameters(pathItem, operation));
                } catch (Exception ex) {
                    testUrl = targetUrl.replaceAll("/+$", "") + pathTemplate;
                }

                String finalTestUrl = testUrl;
                CompletableFuture<Void> future = CompletableFuture.runAsync(() -> {
                    try {
                        semaphore.acquire();
                        Thread.sleep(Math.max(0, politenessDelayMs));

                        pluginRegistry.runAll(finalTestUrl, method, operation, issues, enableFuzz);

                        performEnhancedChecks(finalTestUrl, method, issues);

                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    } catch (Exception e) {
                        classifyNetworkError(e, finalTestUrl, method, issues);
                    } finally {
                        semaphore.release();
                    }
                }, executor);
                futures.add(future);
            }
        }

        try {
            CompletableFuture.allOf(futures.toArray(new CompletableFuture[0])).get();
        } catch (Exception e) {
            log.warn("Error awaiting futures: {}", e.getMessage());
        } finally {
            executor.shutdownNow();
        }

        runGlobalChecks(targetUrl, issues);
        return new ScanReport(specUrl, targetUrl, Instant.now(), totalEndpoints, null, issues);
    }

    private boolean checkTargetReachable(String targetUrl, List<Issue> issues) {
        try {
            HttpResponse<String> resp = clientProvider.request(targetUrl, "GET", authToken);
            int code = resp != null ? resp.statusCode() : 0;
            if ((code >= 200 && code < 400) || code == 401 || code == 403) return true;
            issues.add(new Issue("TARGET_UNREACHABLE", Severity.MEDIUM, "Цель вернула HTTP " + code, targetUrl, "GET", null));
            return false;
        } catch (Exception e) {
            issues.add(new Issue("NETWORK_UNREACHABLE", Severity.MEDIUM, "Ошибка соединения: " + e.getMessage(), targetUrl, "GET", null));
            return false;
        }
    }

    private void performEnhancedChecks(String url, String method, List<Issue> issues) {
        try {
            HttpResponse<String> resp = clientProvider.request(url, method, authToken);
            if (resp == null) return;
            int status = resp.statusCode();
            if (status == 401)
                issues.add(new Issue("ENDPOINT_ERROR_STATUS", Severity.LOW, "Эндпоинт " + url + " вернул HTTP 401 (требуется авторизация)", url, method, "HTTP 401"));
            else if (status == 403)
                issues.add(new Issue("ENDPOINT_ERROR_STATUS", Severity.LOW, "Эндпоинт " + url + " вернул HTTP 403 — доступ запрещён", url, method, "HTTP 403"));
            else if (status >= 500)
                issues.add(new Issue("SERVER_ERROR", Severity.MEDIUM, "Эндпоинт " + url + " вернул HTTP " + status, url, method, null));

            HelperUtils.checkSensitiveFields(resp.body(), url, method, issues);
        } catch (Exception e) {
            classifyNetworkError(e, url, method, issues);
        }
    }

    private void classifyNetworkError(Exception e, String url, String method, List<Issue> issues) {
        if (e instanceof SocketTimeoutException)
            issues.add(new Issue("NETWORK_TIMEOUT", Severity.MEDIUM, "Timeout при подключении к " + url, url, method, null));
        else if (e instanceof ConnectException || e instanceof SocketException)
            issues.add(new Issue("NETWORK_UNREACHABLE", Severity.MEDIUM, "Не удалось подключиться: " + e.getMessage(), url, method, null));
        else
            issues.add(new Issue("NETWORK_ERROR", Severity.MEDIUM, "Ошибка сети: " + e.getMessage(), url, method, null));
    }

    private void runGlobalChecks(String targetUrl, List<Issue> issues) {
        List<String> docs = Arrays.asList("/swagger", "/swagger-ui", "/docs", "/redoc");
        for (String d : docs) {
            String u = targetUrl.replaceAll("/+$", "") + d;
            try {
                HttpResponse<String> r = clientProvider.request(u, "GET", authToken);
                if (r != null && r.statusCode() >= 200 && r.statusCode() < 300)
                    issues.add(new Issue("SECURITY_MISCONFIGURATION", Severity.MEDIUM, "Публичный доступ к документации API: " + u, u, "GET", null));
            } catch (Exception ignored) {}
        }

        try {
            String jwk = targetUrl.replaceAll("/+$", "") + "/.well-known/jwks.json";
            HttpResponse<String> r = clientProvider.request(jwk, "GET", authToken);
            if (r != null && r.statusCode() >= 200 && r.statusCode() < 300)
                issues.add(new Issue("SECURITY_MISCONFIGURATION", Severity.MEDIUM, "Публичный доступ к JWKS: " + jwk, jwk, "GET", null));
        } catch (Exception ignored) {}
    }
}
