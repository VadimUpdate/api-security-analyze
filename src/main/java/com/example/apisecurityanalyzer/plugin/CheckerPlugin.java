package com.example.apisecurityanalyzer.plugin;

import com.example.apisecurityanalyzer.model.Issue;
import io.swagger.v3.oas.models.Operation;

import java.util.List;

public interface CheckerPlugin {
    /**
     * Запуск проверки для одного эндпоинта.
     */
    void runCheck(String url, String method, Operation operation, List<Issue> issues, boolean enableFuzz);

    /**
     * Запуск всех проверок плагина (может просто делегировать в runCheck).
     */
    void runAll(String url, String method, Operation operation, List<Issue> issues, boolean enableFuzz);
}
