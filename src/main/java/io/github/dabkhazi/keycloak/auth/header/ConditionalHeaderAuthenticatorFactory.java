package io.github.dabkhazi.keycloak.auth.header;

import org.keycloak.Config;
import org.keycloak.authentication.authenticators.conditional.ConditionalAuthenticatorFactory;
import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.provider.ProviderConfigurationBuilder;

import java.util.List;

public class ConditionalHeaderAuthenticatorFactory implements ConditionalAuthenticatorFactory {

    public static final String PROVIDER_ID = "conditional-http-header";

    public static final String CONF_HEADER_NAME = "header_name";
    public static final String CONF_HEADER_REGEX = "header_regex";
    public static final String CONF_NEGATE_RESULT = "negate_result";

    private static final AuthenticationExecutionModel.Requirement[] REQUIREMENT_CHOICES = {
            AuthenticationExecutionModel.Requirement.REQUIRED,
            AuthenticationExecutionModel.Requirement.DISABLED
    };

    private static final List<ProviderConfigProperty> CONFIG_PROPERTIES = ProviderConfigurationBuilder.create()
            .property()
                .name(CONF_HEADER_NAME)
                .label("HTTP header name")
                .helpText("Name of the incoming HTTP header to evaluate, for example X-Forwarded-Host or X-Client-Type.")
                .type(ProviderConfigProperty.STRING_TYPE)
                .add()
            .property()
                .name(CONF_HEADER_REGEX)
                .label("Header regex")
                .helpText("Java regex applied to incoming header values. Condition is true when at least one value matches.")
                .type(ProviderConfigProperty.STRING_TYPE)
                .add()
            .property()
                .name(CONF_NEGATE_RESULT)
                .label("Negate result")
                .helpText("If enabled, inverts the final result of the header regex evaluation.")
                .type(ProviderConfigProperty.BOOLEAN_TYPE)
                .defaultValue(Boolean.FALSE.toString())
                .add()
            .build();

    @Override
    public ConditionalHeaderAuthenticator getSingleton() {
        return ConditionalHeaderAuthenticator.SINGLETON;
    }

    @Override
    public void init(Config.Scope config) {
        // no-op
    }

    @Override
    public void postInit(KeycloakSessionFactory factory) {
        // no-op
    }

    @Override
    public void close() {
        // no-op
    }

    @Override
    public String getId() {
        return PROVIDER_ID;
    }

    @Override
    public String getDisplayType() {
        return "Condition - HTTP Header Regex";
    }

    @Override
    public String getHelpText() {
        return "Evaluates an incoming HTTP header against a regex and optionally negates the result.";
    }

    @Override
    public String getReferenceCategory() {
        return "condition";
    }

    @Override
    public boolean isConfigurable() {
        return true;
    }

    @Override
    public boolean isUserSetupAllowed() {
        return false;
    }

    @Override
    public AuthenticationExecutionModel.Requirement[] getRequirementChoices() {
        return REQUIREMENT_CHOICES;
    }

    @Override
    public List<ProviderConfigProperty> getConfigProperties() {
        return CONFIG_PROPERTIES;
    }
}