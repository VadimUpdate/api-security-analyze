package com.example.apisecurityanalyzer.service;

import com.example.apisecurityanalyzer.model.Issue;
import com.example.apisecurityanalyzer.model.Severity;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.net.http.HttpClient;
import java.net.http.HttpResponse;
import java.util.List;
import java.util.concurrent.locks.ReentrantLock;

public class AuthService {

    private final ClientProvider clientProvider;
    private final ObjectMapper mapper = new ObjectMapper();
    private final HttpClient client;
    private volatile String authToken = null;
    private final ReentrantLock tokenLock = new ReentrantLock();

    public AuthService(ClientProvider clientProvider) {
        this.clientProvider = clientProvider;
        this.client = clientProvider.getClient();
    }

    @FunctionalInterface
    public interface RequestConfigurator {
        void configure(java.net.http.HttpRequest.Builder builder) throws Exception;
    }

    public HttpResponse<String> performRequestWithAuth(
            String method,
            String url,
            String authClientId,
            String authClientSecret,
            RequestConfigurator bodyBlock,
            List<Issue> issues
    ) throws Exception {
        HttpResponse<String> response;
        try {
            response = doRequest(authToken, method, url, bodyBlock);
        } catch (Exception e) {
            if (e.getMessage() != null && e.getMessage().contains("401")) {
                tokenLock.lock();
                try {
                    String newToken = obtainBearerTokenFromSpecOrFallback(null, url, authClientId, authClientSecret, issues);
                    if (newToken != null && !newToken.isBlank()) authToken = newToken;
                } finally {
                    tokenLock.unlock();
                }
                response = doRequest(authToken, method, url, bodyBlock);
            } else {
                throw e;
            }
        }
        return response;
    }

    private HttpResponse<String> doRequest(String token, String method, String url, RequestConfigurator bodyBlock) throws Exception {
        java.net.http.HttpRequest.Builder builder = java.net.http.HttpRequest.newBuilder()
                .uri(new java.net.URI(url))
                .method(method, java.net.http.HttpRequest.BodyPublishers.noBody())
                .header("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64)");

        if (token != null && !token.isEmpty()) builder.header("Authorization", "Bearer " + token);
        if (bodyBlock != null) bodyBlock.configure(builder);

        return client.send(builder.build(), HttpResponse.BodyHandlers.ofString());
    }

    public String obtainBearerTokenFromSpecOrFallback(
            Object openApi,
            String baseUrlCandidate,
            String clientId,
            String clientSecret,
            List<Issue> issues
    ) {
        try {
            String tokenUrl = baseUrlCandidate.replaceAll("/$", "") + "/oauth/token";

            java.net.http.HttpRequest request = java.net.http.HttpRequest.newBuilder()
                    .uri(new java.net.URI(tokenUrl))
                    .POST(java.net.http.HttpRequest.BodyPublishers.ofString(
                            "grant_type=client_credentials&client_id=" + clientId + "&client_secret=" + clientSecret
                    ))
                    .header("Content-Type", "application/x-www-form-urlencoded")
                    .header("User-Agent", "Mozilla/5.0")
                    .build();

            HttpResponse<String> resp = client.send(request, HttpResponse.BodyHandlers.ofString());
            JsonNode node = mapper.readTree(resp.body());
            if (node.has("access_token")) return node.get("access_token").asText();
        } catch (Exception e) {
            addIfNotDuplicate(issues, new Issue(
                    "TOKEN_ERROR",
                    Severity.HIGH,
                    "Не удалось получить токен: " + e.getMessage(),
                    baseUrlCandidate,
                    "POST",
                    null
            ));
        }
        return null;
    }

    private void addIfNotDuplicate(List<Issue> issues, Issue i) {
        boolean exists = issues.stream().anyMatch(issue ->
                issue.getType().equals(i.getType()) &&
                        issue.getPath().equals(i.getPath()) &&
                        issue.getMethod().equals(i.getMethod()));
        if (!exists) issues.add(i);
    }

    public String getAuthToken() { return authToken; }
    public void setAuthToken(String token) { this.authToken = token; }
}
