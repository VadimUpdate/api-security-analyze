package com.example.apisecurityanalyzer.core;

import com.example.apisecurityanalyzer.model.ApiEndpoint;
import com.example.apisecurityanalyzer.model.ApiResponse;
import org.springframework.http.HttpMethod;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Component;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.core.publisher.Mono;

import java.net.URI;

@Component
public class ApiCaller {

    private final WebClient webClient;

    public ApiCaller(WebClient webClient) {
        this.webClient = webClient;
    }

    /**
     * Выполняет HTTP запрос к endpoint (синхронно, использует block()).
     * Если endpoint.path содержит path-параметры в виде {id}, они должны быть уже заменены.
     */
    public ApiResponse call(ApiEndpoint endpoint) {
        String url = normalizeUrl(endpoint.getBaseUrl(), endpoint.getPath());

        try {
            Mono<ResponseEntity<String>> responseEntityMono = webClient.method(mapMethod(endpoint.getMethod()))
                    .uri(URI.create(url))
                    .retrieve()
                    .toEntity(String.class);

            ResponseEntity<String> responseEntity = responseEntityMono.block();

            if (responseEntity == null) {
                return new ApiResponse(endpoint, 0, "No response (null entity)");
            } else {
                String body = responseEntity.getBody() != null ? responseEntity.getBody() : "";
                return new ApiResponse(endpoint, responseEntity.getStatusCodeValue(), body);
            }
        } catch (Exception ex) {
            return new ApiResponse(endpoint, 0, "Request error: " + ex.getMessage());
        }
    }

    private HttpMethod mapMethod(String method) {
        switch (method.toUpperCase()) {
            case "GET": return HttpMethod.GET;
            case "POST": return HttpMethod.POST;
            case "PUT": return HttpMethod.PUT;
            case "DELETE": return HttpMethod.DELETE;
            case "PATCH": return HttpMethod.PATCH;
            default: return HttpMethod.GET;
        }
    }

    private String normalizeUrl(String base, String path) {
        if (base.endsWith("/") && path.startsWith("/")) {
            return base.substring(0, base.length() - 1) + path;
        } else if (!base.endsWith("/") && !path.startsWith("/")) {
            return base + "/" + path;
        } else {
            return base + path;
        }
    }
}
