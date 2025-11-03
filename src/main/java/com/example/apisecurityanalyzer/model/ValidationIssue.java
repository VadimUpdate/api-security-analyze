package com.example.apisecurityanalyzer.model;

import com.fasterxml.jackson.annotation.JsonInclude;
import java.util.Map;
import java.util.Objects;

@JsonInclude(JsonInclude.Include.NON_NULL)
public class ValidationIssue {
    private String description;
    private String severity;
    private String recommendation;
    private Map<String, Object> evidence;

    public ValidationIssue() {}

    public ValidationIssue(String description, String severity, String recommendation, Map<String, Object> evidence) {
        this.description = description;
        this.severity = severity;
        this.recommendation = recommendation;
        this.evidence = evidence;
    }

    public String getDescription() { return description; }
    public void setDescription(String description) { this.description = description; }

    public String getSeverity() { return severity; }
    public void setSeverity(String severity) { this.severity = severity; }

    public String getRecommendation() { return recommendation; }
    public void setRecommendation(String recommendation) { this.recommendation = recommendation; }

    public Map<String, Object> getEvidence() { return evidence; }
    public void setEvidence(Map<String, Object> evidence) { this.evidence = evidence; }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof ValidationIssue)) return false;
        ValidationIssue that = (ValidationIssue) o;
        return Objects.equals(description, that.description) &&
                Objects.equals(severity, that.severity) &&
                Objects.equals(recommendation, that.recommendation) &&
                Objects.equals(evidence, that.evidence);
    }

    @Override
    public int hashCode() {
        return Objects.hash(description, severity, recommendation, evidence);
    }

    @Override
    public String toString() {
        return "ValidationIssue{" +
                "description='" + description + '\'' +
                ", severity='" + severity + '\'' +
                ", recommendation='" + recommendation + '\'' +
                ", evidence=" + evidence +
                '}';
    }
}
