package org.example.config;

import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.stereotype.Component;

import java.util.List;
import java.util.function.Predicate;

@Component
public class RouteValidator {

    private static final List<String> openApiEndPoints = List.of("/auth/welcome", "auth/authenticate", "/auth/validate/");

    public Predicate<ServerHttpRequest> isSecured = request -> openApiEndPoints.stream().noneMatch(uri -> request.getURI().getPath().contains(uri));
}