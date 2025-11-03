package com.example.apisecurityanalyzer.plugin;

public enum HttpMethod {
    GET, POST, PUT, DELETE, PATCH, HEAD, OPTIONS;

    public static HttpMethod fromString(String m) {
        try {
            return HttpMethod.valueOf(m.toUpperCase());
        } catch (Exception e) {
            return GET;
        }
    }
}
