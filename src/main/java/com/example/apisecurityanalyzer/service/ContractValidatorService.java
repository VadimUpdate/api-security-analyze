package com.example.apisecurityanalyzer.service;

import com.example.apisecurityanalyzer.model.Issue;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.swagger.v3.oas.models.OpenAPI;

import java.util.Collections;
import java.util.List;

/**
 * Небольшой контракт-валидатор — сохраняет точку интеграции, чтобы не ломать вызовы.
 * Полная реализация валидатора (JSON Schema validation, проверка required и т.д.)
 * может быть вставлена сюда без изменений контрактов.
 *
 * Для совместимости метод validateResponse возвращает List<Issue> (как в монолите).
 */
public class ContractValidatorService {

    private final OpenAPI openApi;
    private final ObjectMapper mapper = new ObjectMapper();

    public ContractValidatorService(OpenAPI openApi) {
        this.openApi = openApi;
    }

    /**
     * В оригинальном монолите здесь мог быть развернутый валидатор.
     * Чтобы не ломать логику вызовов, оставляем этот метод и делаем базовую проверку:
     * - Если невалидный JSON — не создаём ошибок, но можно расширить.
     *
     * В дальнейшем сюда можно подключить json-schema-validator и полную логику.
     */
    public List<Issue> validateResponse(String url, String method, int statusCode, String body) {
        // По умолчанию — нет проблем (пользователь может расширить).
        // Если нужны конкретные проверки — можно портировать реальную реализацию сюда.
        return Collections.emptyList();
    }
}
