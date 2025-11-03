package com.example.apisecurityanalyzer.core;

import com.example.apisecurityanalyzer.model.ApiResponse;
import com.example.apisecurityanalyzer.model.ValidationIssue;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.networknt.schema.JsonSchema;
import com.networknt.schema.JsonSchemaFactory;
import com.networknt.schema.SpecVersion;
import com.networknt.schema.ValidationMessage;
import io.swagger.v3.oas.models.OpenAPI;
import io.swagger.v3.oas.models.Operation;
import io.swagger.v3.oas.models.media.MediaType;
import org.springframework.stereotype.Component;

import java.util.*;
import java.util.stream.Collectors;

@Component
public class ResponseValidator {

    private final ObjectMapper objectMapper;
    private final JsonSchemaFactory schemaFactory;

    public ResponseValidator(ObjectMapper objectMapper) {
        this.objectMapper = objectMapper;
        this.schemaFactory = JsonSchemaFactory.getInstance(SpecVersion.VersionFlag.V7);
    }

    /**
     * Валидирует ApiResponse в контексте OpenAPI operation.
     * Возвращает список ValidationIssue (пусто если проблем нет)
     */
    public List<ValidationIssue> validate(OpenAPI openAPI, Operation operation, String oasPathKey, ApiResponse resp) {
        List<ValidationIssue> issues = new ArrayList<>();

        io.swagger.v3.oas.models.responses.ApiResponse oasResponse = findOasResponseForStatus(operation, resp.getStatus());
        if (oasResponse == null) {
            issues.add(new ValidationIssue(
                    "Undocumented response status: " + resp.getStatus(),
                    "MEDIUM",
                    null,
                    null
            ));
            return issues;
        }

        Map<String, MediaType> content = oasResponse.getContent();
        MediaType mediaType = (content != null) ? content.get("application/json") : null;

        if (mediaType == null) {
            if (resp.getBody() != null && !resp.getBody().isBlank()) {
                issues.add(new ValidationIssue(
                        "Response body present but spec does not define application/json content",
                        "LOW",
                        null,
                        null
                ));
            }
            return issues;
        }

        Object schemaObj = mediaType.getSchema();
        if (schemaObj == null) {
            return issues; // spec описывает application/json, но без schema
        }

        try {
            JsonNode schemaNode = objectMapper.valueToTree(schemaObj);
            JsonSchema jsonSchema = schemaFactory.getSchema(schemaNode);

            JsonNode instance = safeParseJson(resp.getBody());
            if (instance == null) {
                issues.add(new ValidationIssue(
                        "Expected JSON body according to spec but response body is empty or not JSON",
                        "HIGH",
                        null,
                        null
                ));
                return issues;
            }

            Set<ValidationMessage> errors = jsonSchema.validate(instance);
            if (!errors.isEmpty()) {
                String msg = errors.stream()
                        .map(ValidationMessage::getMessage)
                        .collect(Collectors.joining("; "));
                Severity severity = determineSeverity(errors);
                issues.add(new ValidationIssue(
                        "Schema validation failed: " + msg,
                        severity.name(),
                        null,
                        null
                ));
            }

        } catch (Exception ex) {
            issues.add(new ValidationIssue(
                    "Schema validation error: " + ex.getMessage(),
                    "MEDIUM",
                    null,
                    null
            ));
        }

        return issues;
    }

    private io.swagger.v3.oas.models.responses.ApiResponse findOasResponseForStatus(Operation operation, int status) {
        if (operation.getResponses() == null) return null;

        String statusStr = Integer.toString(status);
        if (operation.getResponses().containsKey(statusStr)) return operation.getResponses().get(statusStr);

        if (status >= 200 && status <= 299) {
            if (operation.getResponses().containsKey("200")) return operation.getResponses().get("200");
            if (operation.getResponses().containsKey("201")) return operation.getResponses().get("201");
        }

        return operation.getResponses().get("default");
    }

    private JsonNode safeParseJson(String body) {
        if (body == null || body.isBlank()) return null;
        try {
            return objectMapper.readTree(body);
        } catch (Exception e) {
            return null;
        }
    }

    private Severity determineSeverity(Set<ValidationMessage> errors) {
        boolean hasRequired = errors.stream()
                .anyMatch(e -> e.getMessage().toLowerCase(Locale.ROOT).contains("required"));
        return hasRequired ? Severity.HIGH : Severity.MEDIUM;
    }

    private enum Severity { HIGH, MEDIUM, LOW }
}
