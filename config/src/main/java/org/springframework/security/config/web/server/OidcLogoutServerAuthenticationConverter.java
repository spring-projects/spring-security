/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.config.web.server;

import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import reactor.core.publisher.Mono;

import org.springframework.http.HttpMethod;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.client.registration.ReactiveClientRegistrationRepository;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.web.authentication.AuthenticationConverter;
import org.springframework.security.web.server.authentication.ServerAuthenticationConverter;
import org.springframework.security.web.server.util.matcher.PathPatternParserServerWebExchangeMatcher;
import org.springframework.security.web.server.util.matcher.ServerWebExchangeMatcher;
import org.springframework.util.Assert;
import org.springframework.web.server.ServerWebExchange;

/**
 * An {@link AuthenticationConverter} that extracts the OIDC Logout Token authentication
 * request.
 *
 * @author Josh Cummings
 * @since 6.2
 */
final class OidcLogoutServerAuthenticationConverter implements ServerAuthenticationConverter {

	private static final String DEFAULT_LOGOUT_URI = "/logout/connect/back-channel/{registrationId}";

	private final Log logger = LogFactory.getLog(getClass());

	private final ReactiveClientRegistrationRepository clientRegistrationRepository;

	private ServerWebExchangeMatcher exchangeMatcher = new PathPatternParserServerWebExchangeMatcher(DEFAULT_LOGOUT_URI,
			HttpMethod.POST);

	OidcLogoutServerAuthenticationConverter(ReactiveClientRegistrationRepository clientRegistrationRepository) {
		Assert.notNull(clientRegistrationRepository, "clientRegistrationRepository cannot be null");
		this.clientRegistrationRepository = clientRegistrationRepository;
	}

	@Override
	public Mono<Authentication> convert(ServerWebExchange exchange) {
		return this.exchangeMatcher.matches(exchange)
			.filter(ServerWebExchangeMatcher.MatchResult::isMatch)
			.flatMap((match) -> {
				String registrationId = (String) match.getVariables().get("registrationId");
				return this.clientRegistrationRepository.findByRegistrationId(registrationId)
					.switchIfEmpty(Mono.error(() -> {
						this.logger
							.debug("Did not process OIDC Back-Channel Logout since no ClientRegistration was found");
						return new OAuth2AuthenticationException(OAuth2ErrorCodes.INVALID_REQUEST);
					}));
			})
			.flatMap((clientRegistration) -> exchange.getFormData().map((data) -> {
				String logoutToken = data.getFirst("logout_token");
				return new OidcLogoutAuthenticationToken(logoutToken, clientRegistration);
			}).switchIfEmpty(Mono.error(() -> {
				this.logger.debug("Failed to process OIDC Back-Channel Logout since no logout token was found");
				return new OAuth2AuthenticationException(OAuth2ErrorCodes.INVALID_REQUEST);
			})));
	}

	/**
	 * The logout endpoint. Defaults to
	 * {@code /logout/connect/back-channel/{registrationId}}.
	 * @param exchangeMatcher the {@link ServerWebExchangeMatcher} to use
	 */
	void setExchangeMatcher(ServerWebExchangeMatcher exchangeMatcher) {
		Assert.notNull(exchangeMatcher, "exchangeMatcher cannot be null");
		this.exchangeMatcher = exchangeMatcher;
	}

}
