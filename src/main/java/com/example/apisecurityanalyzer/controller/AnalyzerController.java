package com.example.apisecurityanalyzer.controller;

import com.example.apisecurityanalyzer.model.ScanReport;
import com.example.apisecurityanalyzer.service.ApiScanService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api")
public class AnalyzerController {

    private final ApiScanService apiScanService;

    @Autowired
    public AnalyzerController(ApiScanService apiScanService) {
        this.apiScanService = apiScanService;
    }

    @PostMapping("/analyze")
    public ScanReport analyze(@RequestBody ScanRequest request) {
        return apiScanService.runScan(
                request.getSpecUrl(),
                request.getTargetUrl(),
                request.getMaxConcurrency() != null ? request.getMaxConcurrency() : 4,
                request.getPolitenessDelayMs() != null ? request.getPolitenessDelayMs() : 150,
                request.getAuthClientId(),
                request.getAuthClientSecret(),
                request.getEnableFuzzing() != null && request.getEnableFuzzing()
        );
    }

    public static class ScanRequest {
        private String specUrl;
        private String targetUrl;
        private Integer maxConcurrency = 4;
        private Integer politenessDelayMs = 150;
        private String authClientId;
        private String authClientSecret;
        private Boolean enableFuzzing = false;

        public String getSpecUrl() { return specUrl; }
        public void setSpecUrl(String specUrl) { this.specUrl = specUrl; }
        public String getTargetUrl() { return targetUrl; }
        public void setTargetUrl(String targetUrl) { this.targetUrl = targetUrl; }
        public Integer getMaxConcurrency() { return maxConcurrency; }
        public void setMaxConcurrency(Integer maxConcurrency) { this.maxConcurrency = maxConcurrency; }
        public Integer getPolitenessDelayMs() { return politenessDelayMs; }
        public void setPolitenessDelayMs(Integer politenessDelayMs) { this.politenessDelayMs = politenessDelayMs; }
        public String getAuthClientId() { return authClientId; }
        public void setAuthClientId(String authClientId) { this.authClientId = authClientId; }
        public String getAuthClientSecret() { return authClientSecret; }
        public void setAuthClientSecret(String authClientSecret) { this.authClientSecret = authClientSecret; }
        public Boolean getEnableFuzzing() { return enableFuzzing; }
        public void setEnableFuzzing(Boolean enableFuzzing) { this.enableFuzzing = enableFuzzing; }
    }
}
