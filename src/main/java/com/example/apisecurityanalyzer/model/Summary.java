package com.example.apisecurityanalyzer.model;

import com.fasterxml.jackson.annotation.JsonInclude;
import java.util.Map;
import java.util.stream.Collectors;

@JsonInclude(JsonInclude.Include.NON_NULL)
public class Summary {
    private int totalIssues;
    private Map<String, Integer> issuesByType;
    private int uniqueEndpoints;

    public Summary() {}

    // Конструктор с конвертацией Long -> Integer
    public Summary(int totalIssues, Map<String, Long> issuesByTypeLong, int uniqueEndpoints) {
        this.totalIssues = totalIssues;
        this.uniqueEndpoints = uniqueEndpoints;
        if (issuesByTypeLong != null) {
            this.issuesByType = issuesByTypeLong.entrySet().stream()
                    .collect(Collectors.toMap(Map.Entry::getKey, e -> e.getValue().intValue()));
        }
    }

    public int getTotalIssues() { return totalIssues; }
    public void setTotalIssues(int totalIssues) { this.totalIssues = totalIssues; }

    public Map<String, Integer> getIssuesByType() { return issuesByType; }
    public void setIssuesByType(Map<String, Integer> issuesByType) { this.issuesByType = issuesByType; }

    public int getUniqueEndpoints() { return uniqueEndpoints; }
    public void setUniqueEndpoints(int uniqueEndpoints) { this.uniqueEndpoints = uniqueEndpoints; }
}
