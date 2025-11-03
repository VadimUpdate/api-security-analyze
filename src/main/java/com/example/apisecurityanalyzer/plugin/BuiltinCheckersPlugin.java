package com.example.apisecurityanalyzer.plugin;

import com.example.apisecurityanalyzer.model.Issue;
import com.example.apisecurityanalyzer.model.Severity;
import com.example.apisecurityanalyzer.service.*;

import io.swagger.v3.oas.models.Operation;

import java.net.http.HttpResponse;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;

public class BuiltinCheckersPlugin implements CheckerPlugin {

    private final ClientProvider clientProvider;
    private final AuthService authService;
    private final boolean enableFuzz;
    private final FuzzerService fuzzer;

    public BuiltinCheckersPlugin(ClientProvider clientProvider, AuthService authService) {
        this(clientProvider, authService, false, 150L, 4, 10);
    }

    public BuiltinCheckersPlugin(ClientProvider clientProvider,
                                 AuthService authService,
                                 boolean enableFuzz,
                                 long politenessDelayMs,
                                 int maxFuzzConcurrency,
                                 int maxFuzzPayloads) {
        this.clientProvider = clientProvider;
        this.authService = authService;
        this.enableFuzz = enableFuzz;
        this.fuzzer = new FuzzerService(authService, enableFuzz, politenessDelayMs, maxFuzzConcurrency, maxFuzzPayloads);
    }

    @Override
    public String getName() {
        return "BuiltinCheckers";
    }

    // Реализация abstract метода CheckerPlugin
    @Override
    public void runCheck(String url, String method, Operation operation, List<Issue> issues) {
        runCheck(url, method, operation, issues, this.enableFuzz);
    }

    @Override
    public void runCheck(String url, String method, Operation operation, List<Issue> issues, boolean enableFuzz) {
        HttpMethod httpMethod = HttpMethod.fromString(method);

        if (httpMethod == HttpMethod.GET || httpMethod == HttpMethod.HEAD) {
            safeGetHeadCheck(url, httpMethod, issues, operation, enableFuzz);
        }

        if (httpMethod == HttpMethod.POST || httpMethod == HttpMethod.PUT || httpMethod == HttpMethod.PATCH) {
            safeWriteMethodsCheck(url, httpMethod, issues, operation, enableFuzz);
        }

        performAdminAndDocChecks(url, issues);

        // Quick injection via query param
        try {
            String injUrl = url.contains("?") ? url + "&__scan_inj=' OR '1'='1" : url + "?__scan_inj=' OR '1'='1";
            HttpResponse<String> resp = authService.performRequestWithAuth("GET", injUrl, "", "", null, issues);
            int code = resp != null ? resp.statusCode() : 0;
            String body = resp != null ? resp.body() : "";
            if (code >= 200 && code < 300) {
                if (body != null && (body.toLowerCase(Locale.ROOT).contains("sql")
                        || body.toLowerCase(Locale.ROOT).contains("syntax")
                        || body.toLowerCase(Locale.ROOT).contains("exception"))) {
                    HelperUtils.addIfNotDuplicate(issues, new Issue(
                            "INJECTION",
                            Severity.HIGH,
                            "Потенциальная инъекция через query param: " + injUrl,
                            injUrl,
                            "GET",
                            body.length() > 300 ? body.substring(0, 300) : body
                    ));
                }
            }
        } catch (Exception ignored) {}
    }

    @Override
    public void run(String url, String method, Operation operation, List<Issue> issues, boolean enableFuzz) {
        runCheck(url, method, operation, issues, enableFuzz);
    }

    // === GET / HEAD ===
    private void safeGetHeadCheck(String url, HttpMethod method, List<Issue> issues, Operation operation, boolean enableFuzz) {
        try {
            HttpResponse<String> resp = authService.performRequestWithAuth("GET", url, "", "", null, issues);
            int code = resp != null ? resp.statusCode() : 0;
            String body = resp != null ? resp.body() : "";

            if (code < 200 || code >= 400) {
                HelperUtils.addIfNotDuplicate(issues, new Issue(
                        "ENDPOINT_ERROR_STATUS",
                        code >= 500 ? Severity.HIGH : Severity.LOW,
                        "Эндпоинт " + url + " вернул HTTP " + code,
                        url,
                        method.name(),
                        "HTTP " + code
                ));
            }

            if (url.matches(".*/\\d+/?$") || url.endsWith("/1")) {
                HelperUtils.addIfNotDuplicate(issues, new Issue(
                        "BOLA",
                        Severity.MEDIUM,
                        "Публичный доступ к ресурсу с идентификатором — потенциальная BOLA, HTTP " + code,
                        url,
                        method.name(),
                        "HTTP " + code
                ));
            }

            if (body != null && HelperUtils.containsSensitiveField(body)) {
                HelperUtils.addIfNotDuplicate(issues, new Issue(
                        "EXCESSIVE_DATA_EXPOSURE",
                        Severity.HIGH,
                        "Ответ содержит возможные чувствительные поля, HTTP " + code,
                        url,
                        method.name(),
                        body.length() > 300 ? body.substring(0, 300) : body
                ));
            }

            HelperUtils.checkIDOR(url, method.name(), issues, "", "");

            boolean requiresAuth = (operation != null && operation.getSecurity() != null && !operation.getSecurity().isEmpty())
                    || (operation != null && operation.getResponses() != null && operation.getResponses().containsKey("401"));
            if (requiresAuth) {
                checkBrokenAuth(url, method.name(), issues);
            }

            checkRateLimiting(url, method, issues);

            if (enableFuzz && method == HttpMethod.GET && fuzzer != null) {
                try { fuzzer.fuzzEndpoint(url, method, issues); } catch (Exception ignored) {}
            }

        } catch (Exception e) {
            HelperUtils.addIfNotDuplicate(issues, new Issue(
                    "NETWORK_ERROR",
                    Severity.MEDIUM,
                    "Ошибка сети при GET/HEAD " + url + ": " + (e.getMessage() == null ? "unknown" : e.getMessage()),
                    url,
                    method.name(),
                    null
            ));
        }
    }

    // === POST / PUT / PATCH ===
    private void safeWriteMethodsCheck(String url, HttpMethod method, List<Issue> issues, Operation operation, boolean enableFuzz) {
        String[] sampleBodies = new String[] {
                "{\"__scanner_probe\":true,\"role\":\"admin\",\"isAdmin\":true}",
                "{\"test\":\"scanner\"}"
        };

        for (String body : sampleBodies) {
            try {
                AuthService.RequestConfigurator cfg = builder -> {
                    builder.header("Content-Type", "application/json");
                    builder.header("X-Scanner-Probe", "true");
                    builder.POST(java.net.http.HttpRequest.BodyPublishers.ofString(body));
                };

                HttpResponse<String> resp = authService.performRequestWithAuth("POST", url, "", "", cfg, issues);
                int code = resp != null ? resp.statusCode() : 0;
                String respBody = resp != null ? resp.body() : "";

                if ((method == HttpMethod.POST || method == HttpMethod.PUT) && code >= 200 && code < 300) {
                    if (respBody != null && !respBody.toLowerCase(Locale.ROOT).contains("error")
                            && !respBody.toLowerCase(Locale.ROOT).contains("validation")) {
                        if (body.contains("isAdmin") || body.contains("role")) {
                            HelperUtils.addIfNotDuplicate(issues, new Issue(
                                    "MASS_ASSIGNMENT",
                                    Severity.MEDIUM,
                                    "POST/PUT принял дополнительные/административные поля, HTTP " + code,
                                    url,
                                    method.name(),
                                    respBody.length() > 300 ? respBody.substring(0, 300) : respBody
                            ));
                        }
                    }
                }

                if (respBody != null && (respBody.contains("Exception") || respBody.contains("StackTrace") || respBody.contains("java.lang"))) {
                    HelperUtils.addIfNotDuplicate(issues, new Issue(
                            "INSUFFICIENT_LOGGING",
                            Severity.MEDIUM,
                            "Сервер возвращает подробные ошибки/стек-трейс, HTTP " + code,
                            url,
                            method.name(),
                            respBody.length() > 300 ? respBody.substring(0, 300) : respBody
                    ));
                }

            } catch (Exception e) {
                HelperUtils.addIfNotDuplicate(issues, new Issue(
                        "NETWORK_ERROR",
                        Severity.MEDIUM,
                        "Ошибка сети при " + method.name() + " " + url + ": " + (e.getMessage() == null ? "unknown" : e.getMessage()),
                        url,
                        method.name(),
                        null
                ));
            }
        }

        checkRateLimiting(url, method, issues);

        if (enableFuzz && fuzzer != null) {
            try { fuzzer.fuzzEndpoint(url, method, issues); } catch (Exception ignored) {}
        }
    }

    private void performAdminAndDocChecks(String url, List<Issue> issues) {
        List<String> docsPaths = Arrays.asList("/swagger", "/swagger-ui", "/docs", "/redoc");
        for (String dp : docsPaths) {
            try {
                String docUrl = url.endsWith("/") ? url.substring(0, url.length()-1) + dp : url + dp;
                HttpResponse<String> resp = authService.performRequestWithAuth("GET", docUrl, "", "", null, issues);
                if (resp != null && resp.statusCode() >= 200 && resp.statusCode() < 300) {
                    HelperUtils.addIfNotDuplicate(issues, new Issue(
                            "SECURITY_MISCONFIGURATION",
                            Severity.MEDIUM,
                            "Публичный доступ к документации API: " + docUrl,
                            docUrl,
                            "GET",
                            null
                    ));
                }
            } catch (Exception ignored) {}
        }
    }

    private void checkBrokenAuth(String url, String method, List<Issue> issues) {
        try {
            HttpResponse<String> withoutAuth = authService.performRequestWithAuth("GET", url, "", "", null, issues);
            if (withoutAuth != null && withoutAuth.statusCode() >= 200 && withoutAuth.statusCode() < 300) {
                HelperUtils.addIfNotDuplicate(issues, new Issue(
                        "BROKEN_AUTH",
                        Severity.HIGH,
                        "Эндпоинт, объявленный как требующий авторизацию, доступен без токена: " + url,
                        url,
                        method,
                        null
                ));
            }
        } catch (Exception ignored) {}
    }

    private void checkRateLimiting(String url, HttpMethod method, List<Issue> issues) {
        try {
            boolean triggered = false;
            for (int i = 0; i < 5; i++) {
                HttpResponse<String> resp = authService.performRequestWithAuth("GET", url, "", "", null, issues);
                if (resp != null && resp.statusCode() == 429) {
                    triggered = true;
                    break;
                }
            }
            if (!triggered) {
                HelperUtils.addIfNotDuplicate(issues, new Issue(
                        "RATE_LIMITING",
                        Severity.MEDIUM,
                        "Эндпоинт " + url + " не защищен rate limiting",
                        url,
                        method.name(),
                        null
                ));
            }
        } catch (Exception ignored) {}
    }

    public enum HttpMethod {
        GET, POST, PUT, DELETE, PATCH, HEAD, OPTIONS;

        public static HttpMethod fromString(String m) {
            if (m == null) return GET;
            try { return HttpMethod.valueOf(m.toUpperCase(Locale.ROOT)); }
            catch (Exception e) { return GET; }
        }
    }
}
