package io.github.dabkhazi.keycloak.auth.header;

import jakarta.ws.rs.core.HttpHeaders;
import org.jboss.logging.Logger;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.authenticators.conditional.ConditionalAuthenticator;
import org.keycloak.http.HttpRequest;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;

import java.util.List;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/**
 * Conditional authenticator that evaluates an incoming HTTP header against a regex.
 *
 * Supported configuration:
 * - header_name: header to read from the incoming request
 * - header_regex: regex to apply to one or more header values
 * - negate_result: invert the resulting boolean condition
 */
public class ConditionalHeaderAuthenticator implements ConditionalAuthenticator {

    private static final Logger LOG = Logger.getLogger(ConditionalHeaderAuthenticator.class);
    private final ConcurrentHashMap<String, PatternHolder> patternCache = new ConcurrentHashMap<>();

    static final ConditionalHeaderAuthenticator SINGLETON = new ConditionalHeaderAuthenticator();

    @Override
    public boolean matchCondition(AuthenticationFlowContext context) {
        AuthenticatorConfigModel config = context.getAuthenticatorConfig();
        if (config == null || config.getConfig() == null) {
            LOG.debug("Authenticator config is missing, condition returns false");
            return false;
        }

        String headerName = trimToNull(config.getConfig().get(ConditionalHeaderAuthenticatorFactory.CONF_HEADER_NAME));
        String headerRegex = trimToNull(config.getConfig().get(ConditionalHeaderAuthenticatorFactory.CONF_HEADER_REGEX));
        boolean negate = Boolean.parseBoolean(config.getConfig().getOrDefault(
                ConditionalHeaderAuthenticatorFactory.CONF_NEGATE_RESULT,
                Boolean.FALSE.toString()));

        if (headerName == null || headerRegex == null) {
            LOG.debugf("Required config is missing: headerName=%s, headerRegex=%s", headerName, headerRegex);
            return applyNegation(false, negate);
        }

        Pattern pattern = getOrCompilePattern(headerName, headerRegex);
        if (pattern == null) {
            return false;
        }

        HttpRequest request = context.getHttpRequest();
        if (request == null) {
            LOG.debug("HttpRequest is missing, condition returns false");
            return applyNegation(false, negate);
        }

        HttpHeaders headers = request.getHttpHeaders();
        if (headers == null) {
            LOG.debug("HttpHeaders are missing, condition returns false");
            return applyNegation(false, negate);
        }

        List<String> values = headers.getRequestHeaders().get(headerName);
        boolean matched = values != null && values.stream()
                .filter(v -> v != null)
                .anyMatch(v -> pattern.matcher(v).matches());

        boolean result = applyNegation(matched, negate);
        LOG.debugf("Conditional header evaluation finished: headerName=%s, regex=%s, negate=%s, matched=%s, result=%s",
                headerName, headerRegex, negate, matched, result);
        return result;
    }

    private boolean applyNegation(boolean value, boolean negate) {
        return negate ? !value : value;
    }

    private String trimToNull(String value) {
        if (value == null) {
            return null;
        }
        String trimmed = value.trim();
        return trimmed.isEmpty() ? null : trimmed;
    }

    @Override
    public void authenticate(AuthenticationFlowContext context) {
        // no-op, conditional authenticators are not interactive authenticators
    }

    @Override
    public void action(AuthenticationFlowContext context) {
        // no-op, conditional authenticators only evaluate matchCondition
    }

    @Override
    public boolean requiresUser() {
        return false;
    }

    @Override
    public boolean configuredFor(KeycloakSession session, RealmModel realm, UserModel user) {
        return true;
    }

    @Override
    public void setRequiredActions(KeycloakSession session, RealmModel realm, UserModel user) {
        // no-op
    }

    @Override
    public void close() {
        // no-op
    }

    private Pattern getOrCompilePattern(String headerName, String headerRegex) {
        if (headerRegex == null) {
            return null;
        }

        PatternHolder holder = patternCache.computeIfAbsent(headerRegex, regex -> {
            try {
                return PatternHolder.valid(Pattern.compile(regex));
            } catch (PatternSyntaxException ex) {
                LOG.warnf(ex, "Invalid regex configured for header '%s': %s", headerName, regex);
                return PatternHolder.invalid();
            }
        });

        return holder.valid ? holder.pattern : null;
    }  

    private static final class PatternHolder {
        private final Pattern pattern;
        private final boolean valid;

        private PatternHolder(Pattern pattern, boolean valid) {
            this.pattern = pattern;
            this.valid = valid;
        }

        static PatternHolder valid(Pattern pattern) {
            return new PatternHolder(pattern, true);
        }

        static PatternHolder invalid() {
            return new PatternHolder(null, false);
        }
    }
}
