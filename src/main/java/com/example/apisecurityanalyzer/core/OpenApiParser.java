package com.example.apisecurityanalyzer.core;

import com.example.apisecurityanalyzer.model.ApiEndpoint;
import io.swagger.v3.oas.models.PathItem;
import io.swagger.v3.oas.models.Operation;
import io.swagger.v3.parser.OpenAPIV3Parser;
import io.swagger.v3.oas.models.OpenAPI;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

@Component
public class OpenApiParser {

    /**
     * Парсит OpenAPI спецификацию и возвращает список эндпоинтов.
     *
     * @param specPath путь или URL к OpenAPI JSON/YAML
     * @param baseUrl  базовый URL для эндпоинтов
     * @return список ApiEndpoint
     */
    public List<ApiEndpoint> parse(String specPath, String baseUrl) {
        OpenAPI openAPI = new OpenAPIV3Parser().read(specPath);
        if (openAPI == null) {
            throw new IllegalArgumentException("Не удалось прочитать спецификацию: " + specPath);
        }

        List<ApiEndpoint> endpoints = new ArrayList<>();

        if (openAPI.getPaths() != null) {
            for (Map.Entry<String, PathItem> entry : openAPI.getPaths().entrySet()) {
                String path = entry.getKey();
                PathItem item = entry.getValue();

                if (item.readOperationsMap() != null) {
                    for (Map.Entry<PathItem.HttpMethod, Operation> opEntry : item.readOperationsMap().entrySet()) {
                        PathItem.HttpMethod method = opEntry.getKey();
                        Operation operation = opEntry.getValue();

                        String summary = operation.getSummary() != null ? operation.getSummary() : "";
                        List<String> responses = operation.getResponses() != null
                                ? new ArrayList<>(operation.getResponses().keySet())
                                : new ArrayList<>();

                        endpoints.add(new ApiEndpoint(path, method.name(), summary, responses, baseUrl));
                    }
                }
            }
        }

        return endpoints;
    }
}
