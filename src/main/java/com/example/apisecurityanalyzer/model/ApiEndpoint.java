package com.example.apisecurityanalyzer.model;

import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

public class ApiEndpoint {
    private String path;
    private String method;
    private String summary;
    private List<String> responses;
    private String baseUrl;

    public ApiEndpoint(String path, String method, String baseUrl) {
        this(path, method, "", new ArrayList<>(), baseUrl);
    }

    public ApiEndpoint(String path, String method, String summary, List<String> responses, String baseUrl) {
        this.path = path;
        this.method = method;
        this.summary = summary;
        this.responses = responses != null ? responses : new ArrayList<>();
        this.baseUrl = baseUrl;
    }

    // Getters and Setters
    public String getPath() { return path; }
    public void setPath(String path) { this.path = path; }

    public String getMethod() { return method; }
    public void setMethod(String method) { this.method = method; }

    public String getSummary() { return summary; }
    public void setSummary(String summary) { this.summary = summary; }

    public List<String> getResponses() { return responses; }
    public void setResponses(List<String> responses) { this.responses = responses; }

    public String getBaseUrl() { return baseUrl; }
    public void setBaseUrl(String baseUrl) { this.baseUrl = baseUrl; }

    // equals(), hashCode() и toString() для удобства
    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof ApiEndpoint)) return false;
        ApiEndpoint that = (ApiEndpoint) o;
        return Objects.equals(path, that.path) &&
                Objects.equals(method, that.method) &&
                Objects.equals(summary, that.summary) &&
                Objects.equals(responses, that.responses) &&
                Objects.equals(baseUrl, that.baseUrl);
    }

    @Override
    public int hashCode() {
        return Objects.hash(path, method, summary, responses, baseUrl);
    }

    @Override
    public String toString() {
        return "ApiEndpoint{" +
                "path='" + path + '\'' +
                ", method='" + method + '\'' +
                ", summary='" + summary + '\'' +
                ", responses=" + responses +
                ", baseUrl='" + baseUrl + '\'' +
                '}';
    }
}
