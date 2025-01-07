package org.example.config;

import lombok.extern.slf4j.Slf4j;
import org.example.service.JwtUtil;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.cloud.gateway.filter.GatewayFilter;
import org.springframework.cloud.gateway.filter.factory.AbstractGatewayFilterFactory;
import org.springframework.cloud.gateway.filter.factory.JsonToGrpcGatewayFilterFactory;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;

@Slf4j
@Component
public class AuthGatewayFilter extends AbstractGatewayFilterFactory<JsonToGrpcGatewayFilterFactory.Config> {

    @Autowired
    private JwtUtil jwtUtil;

    @Autowired
    private RouteValidator validator;

    public AuthGatewayFilter() {
        super(JsonToGrpcGatewayFilterFactory.Config.class);
    }

    @Override
    public GatewayFilter apply(JsonToGrpcGatewayFilterFactory.Config config) {
        return (exchange, chain) -> {
            if (validator.isSecured.test(exchange.getRequest())) {
                log.info("\n {} is secured uri", exchange.getRequest().getURI());
                if (!exchange.getRequest().getHeaders().containsKey("Authorization")) {
                    exchange.getResponse().setStatusCode(HttpStatus.UNAUTHORIZED);
                    return exchange.getResponse().setComplete();
                }
                String token = exchange.getRequest().getHeaders().getOrEmpty("Authorization").get(0);
                if (token != null && token.startsWith("Bearer ")) {
                    token = token.substring(7);
                }
                try {
                    String username = jwtUtil.extractAllClaims(token).getSubject();
                    log.info("\n Username : {}", username);
                    if (!jwtUtil.validateToken(token, username)) {
                        log.info("Invalid token : Authorization Failed");
                        exchange.getResponse().setStatusCode(HttpStatus.UNAUTHORIZED);
                        return exchange.getResponse().setComplete();
                    } else {
                        log.info("Valid token : Authorization Success");
                    }
                } catch (Exception e) {
                    exchange.getResponse().setStatusCode(HttpStatus.UNAUTHORIZED);
                    return exchange.getResponse().setComplete();
                }
            } else {
                log.info("\n open(un-secured) api endpoints : {}", exchange.getRequest().getURI());
            }
            return chain.filter(exchange);
        };
    }
}