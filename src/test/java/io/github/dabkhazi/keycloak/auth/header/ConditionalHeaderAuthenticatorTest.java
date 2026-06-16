package io.github.dabkhazi.keycloak.auth.header;

import org.junit.jupiter.api.Test;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.models.AuthenticatorConfigModel;

import java.lang.reflect.Proxy;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertFalse;

class ConditionalHeaderAuthenticatorTest {

    @Test
    void invalidRegexFailsClosedRegardlessOfNegation() {
        ConditionalHeaderAuthenticator authenticator = new ConditionalHeaderAuthenticator();
        AuthenticatorConfigModel config = new AuthenticatorConfigModel();
        config.setConfig(Map.of(
                ConditionalHeaderAuthenticatorFactory.CONF_HEADER_NAME, "X-Env",
                ConditionalHeaderAuthenticatorFactory.CONF_HEADER_REGEX, "[",
                ConditionalHeaderAuthenticatorFactory.CONF_NEGATE_RESULT, Boolean.TRUE.toString()
        ));

        assertFalse(authenticator.matchCondition(contextWithConfig(config)));
    }

    private AuthenticationFlowContext contextWithConfig(AuthenticatorConfigModel config) {
        return (AuthenticationFlowContext) Proxy.newProxyInstance(
                AuthenticationFlowContext.class.getClassLoader(),
                new Class<?>[] { AuthenticationFlowContext.class },
                (proxy, method, args) -> {
                    if ("getAuthenticatorConfig".equals(method.getName())) {
                        return config;
                    }
                    if ("toString".equals(method.getName())) {
                        return "AuthenticationFlowContext test proxy";
                    }
                    throw new UnsupportedOperationException(method.getName());
                });
    }
}
