package com.example.apisecurityanalyzer.model;

import java.util.Objects;

public class ApiResponse {
    private ApiEndpoint endpoint;
    private int status;
    private String body;

    public ApiResponse(ApiEndpoint endpoint, int status, String body) {
        this.endpoint = endpoint;
        this.status = status;
        this.body = body;
    }

    // Getters and Setters
    public ApiEndpoint getEndpoint() { return endpoint; }
    public void setEndpoint(ApiEndpoint endpoint) { this.endpoint = endpoint; }

    public int getStatus() { return status; }
    public void setStatus(int status) { this.status = status; }

    public String getBody() { return body; }
    public void setBody(String body) { this.body = body; }

    // equals(), hashCode() и toString() для удобства
    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof ApiResponse)) return false;
        ApiResponse that = (ApiResponse) o;
        return status == that.status &&
                Objects.equals(endpoint, that.endpoint) &&
                Objects.equals(body, that.body);
    }

    @Override
    public int hashCode() {
        return Objects.hash(endpoint, status, body);
    }

    @Override
    public String toString() {
        return "ApiResponse{" +
                "endpoint=" + endpoint +
                ", status=" + status +
                ", body='" + body + '\'' +
                '}';
    }
}
