package com.example.apisecurityanalyzer.service;

import com.example.apisecurityanalyzer.model.Issue;
import com.example.apisecurityanalyzer.model.Severity;
import com.example.apisecurityanalyzer.plugin.BuiltinCheckersPlugin;

import java.net.http.HttpResponse;
import java.util.List;
import java.util.concurrent.*;

public class FuzzerService {

    private final ApiScanService apiScanService;
    private final boolean enabled;
    private final long politenessDelayMs;
    private final int maxConcurrency;
    private final int maxPayloads;

    private final ExecutorService executor;

    public FuzzerService(ApiScanService apiScanService,
                         boolean enabled,
                         long politenessDelayMs,
                         int maxConcurrency,
                         int maxPayloads) {
        this.apiScanService = apiScanService;
        this.enabled = enabled;
        this.politenessDelayMs = politenessDelayMs;
        this.maxConcurrency = maxConcurrency;
        this.maxPayloads = maxPayloads;
        this.executor = Executors.newFixedThreadPool(maxConcurrency);
    }

    public void fuzzEndpoint(String url, BuiltinCheckersPlugin.HttpMethod method, List<Issue> issues) {
        if (!enabled) return;

        String[] payloads = generateFuzzPayloads();
        CountDownLatch latch = new CountDownLatch(Math.min(payloads.length, maxPayloads));

        for (int i = 0; i < Math.min(payloads.length, maxPayloads); i++) {
            final String payload = payloads[i];
            executor.submit(() -> {
                try {
                    Thread.sleep(politenessDelayMs);
                    HttpResponse<String> resp = apiScanService.performRequestWithAuth(method, url, payload, "", null, issues);
                    int code = resp != null ? resp.statusCode() : 0;
                    String body = resp != null ? resp.body() : "";

                    if (code >= 200 && code < 300 && body != null && (body.contains("Exception") || body.contains("SQL") || body.contains("syntax"))) {
                        HelperUtils.addIfNotDuplicate(issues, new Issue(
                                "FUZZING_DETECTED",
                                Severity.MEDIUM,
                                "Возможная уязвимость обнаружена при фуззинге: " + url,
                                url,
                                method.name(),
                                body.length() > 300 ? body.substring(0, 300) : body
                        ));
                    }

                } catch (Exception ignored) {
                } finally {
                    latch.countDown();
                }
            });
        }

        try {
            latch.await(60, TimeUnit.SECONDS);
        } catch (InterruptedException ignored) {
        }
    }

    private String[] generateFuzzPayloads() {
        return new String[]{
                "' OR '1'='1",
                "<script>alert(1)</script>",
                "../../etc/passwd",
                "{\"role\":\"admin\"}",
                "{\"isAdmin\":true}",
                "'; DROP TABLE users; --",
                "{\"test\":\"scanner\"}"
        };
    }

    public void shutdown() {
        executor.shutdownNow();
    }
}
