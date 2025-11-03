package com.example.apisecurityanalyzer.model;

public class AnalyzeRequest {
    private String specUrl;
    private String targetUrl;
    private Integer maxConcurrency;
    private Integer politenessDelayMs;

    // Конструктор с параметрами
    public AnalyzeRequest(String specUrl, String targetUrl, Integer maxConcurrency, Integer politenessDelayMs) {
        this.specUrl = specUrl;
        this.targetUrl = targetUrl;
        this.maxConcurrency = maxConcurrency != null ? maxConcurrency : 5;
        this.politenessDelayMs = politenessDelayMs != null ? politenessDelayMs : 100;
    }

    // Конструктор без параметров (по необходимости для сериализации)
    public AnalyzeRequest() {
        this.maxConcurrency = 5;
        this.politenessDelayMs = 100;
    }

    // Геттеры и сеттеры
    public String getSpecUrl() {
        return specUrl;
    }

    public void setSpecUrl(String specUrl) {
        this.specUrl = specUrl;
    }

    public String getTargetUrl() {
        return targetUrl;
    }

    public void setTargetUrl(String targetUrl) {
        this.targetUrl = targetUrl;
    }

    public Integer getMaxConcurrency() {
        return maxConcurrency;
    }

    public void setMaxConcurrency(Integer maxConcurrency) {
        this.maxConcurrency = maxConcurrency;
    }

    public Integer getPolitenessDelayMs() {
        return politenessDelayMs;
    }

    public void setPolitenessDelayMs(Integer politenessDelayMs) {
        this.politenessDelayMs = politenessDelayMs;
    }

    @Override
    public String toString() {
        return "AnalyzeRequest{" +
                "specUrl='" + specUrl + '\'' +
                ", targetUrl='" + targetUrl + '\'' +
                ", maxConcurrency=" + maxConcurrency +
                ", politenessDelayMs=" + politenessDelayMs +
                '}';
    }
}
