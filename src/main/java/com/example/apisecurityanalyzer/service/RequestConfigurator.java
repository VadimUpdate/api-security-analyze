package com.example.apisecurityanalyzer.service;

/**
 * Functional interface для конфигурирования java.net.http.HttpRequest.Builder
 */
@FunctionalInterface
public interface RequestConfigurator {
    void configure(java.net.http.HttpRequest.Builder builder) throws Exception;
}
