package com.example.apisecurityanalyzer.model;

import com.fasterxml.jackson.annotation.JsonInclude;
import java.time.Instant;
import java.util.List;
import java.util.Map;

@JsonInclude(JsonInclude.Include.NON_NULL)
public class ScanReport {
    private String specUrl;
    private String targetUrl;
    private Instant timestamp;
    private int totalEndpoints;
    private Summary summary;
    private List<Issue> issues;

    public ScanReport(String specUrl, String targetUrl, Instant timestamp, int totalEndpoints, Summary summary, List<Issue> issues) {
        this.specUrl = specUrl;
        this.targetUrl = targetUrl;
        this.timestamp = timestamp;
        this.totalEndpoints = totalEndpoints;
        this.summary = summary;
        this.issues = issues;
    }

    public String getSpecUrl() { return specUrl; }
    public void setSpecUrl(String specUrl) { this.specUrl = specUrl; }

    public String getTargetUrl() { return targetUrl; }
    public void setTargetUrl(String targetUrl) { this.targetUrl = targetUrl; }

    public Instant getTimestamp() { return timestamp; }
    public void setTimestamp(Instant timestamp) { this.timestamp = timestamp; }

    public int getTotalEndpoints() { return totalEndpoints; }
    public void setTotalEndpoints(int totalEndpoints) { this.totalEndpoints = totalEndpoints; }

    public Summary getSummary() { return summary; }
    public void setSummary(Summary summary) { this.summary = summary; }

    public List<Issue> getIssues() { return issues; }
    public void setIssues(List<Issue> issues) { this.issues = issues; }
}

@JsonInclude(JsonInclude.Include.NON_NULL)
class Endpoint {
    private String path;
    private List<EndpointMethod> methods;

    public Endpoint(String path, List<EndpointMethod> methods) {
        this.path = path;
        this.methods = methods;
    }

    public String getPath() { return path; }
    public void setPath(String path) { this.path = path; }

    public List<EndpointMethod> getMethods() { return methods; }
    public void setMethods(List<EndpointMethod> methods) { this.methods = methods; }
}

@JsonInclude(JsonInclude.Include.NON_NULL)
class EndpointMethod {
    private String method;                   // GET, POST, PUT, PATCH, DELETE
    private String description;              // описание из OpenAPI
    private List<Issue> issues;
    private List<RequestSample> samples;

    public EndpointMethod(String method, String description, List<Issue> issues, List<RequestSample> samples) {
        this.method = method;
        this.description = description;
        this.issues = issues;
        this.samples = samples;
    }

    public String getMethod() { return method; }
    public void setMethod(String method) { this.method = method; }

    public String getDescription() { return description; }
    public void setDescription(String description) { this.description = description; }

    public List<Issue> getIssues() { return issues; }
    public void setIssues(List<Issue> issues) { this.issues = issues; }

    public List<RequestSample> getSamples() { return samples; }
    public void setSamples(List<RequestSample> samples) { this.samples = samples; }
}

@JsonInclude(JsonInclude.Include.NON_NULL)
class RequestSample {
    private String url;
    private Object requestBody;
    private ResponseSample responseSample;

    public RequestSample() {}

    public RequestSample(String url, Object requestBody, ResponseSample responseSample) {
        this.url = url;
        this.requestBody = requestBody;
        this.responseSample = responseSample;
    }

    public String getUrl() { return url; }
    public void setUrl(String url) { this.url = url; }

    public Object getRequestBody() { return requestBody; }
    public void setRequestBody(Object requestBody) { this.requestBody = requestBody; }

    public ResponseSample getResponseSample() { return responseSample; }
    public void setResponseSample(ResponseSample responseSample) { this.responseSample = responseSample; }
}

@JsonInclude(JsonInclude.Include.NON_NULL)
class ResponseSample {
    private int status;
    private Object body;

    public ResponseSample() {}

    public ResponseSample(int status, Object body) {
        this.status = status;
        this.body = body;
    }

    public int getStatus() { return status; }
    public void setStatus(int status) { this.status = status; }

    public Object getBody() { return body; }
    public void setBody(Object body) { this.body = body; }
}



