package com.example.apisecurityanalyzer.model;

public class Issue {
    private String type;
    private Severity severity;
    private String title;
    private String path;
    private String method;
    private String details;

    public Issue(String type, Severity severity, String title, String path, String method, String details) {
        this.type = type;
        this.severity = severity;
        this.title = title;
        this.path = path;
        this.method = method;
        this.details = details;
    }

    // Геттеры и сеттеры
    public String getType() { return type; }
    public void setType(String type) { this.type = type; }

    public Severity getSeverity() { return severity; }
    public void setSeverity(Severity severity) { this.severity = severity; }

    public String getTitle() { return title; }
    public void setTitle(String title) { this.title = title; }

    public String getPath() { return path; }
    public void setPath(String path) { this.path = path; }

    public String getMethod() { return method; }
    public void setMethod(String method) { this.method = method; }

    public String getDetails() { return details; }
    public void setDetails(String details) { this.details = details; }
}
