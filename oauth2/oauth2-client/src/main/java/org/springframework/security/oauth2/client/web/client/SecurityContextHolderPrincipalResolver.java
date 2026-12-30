/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.client.web.client;

import org.jspecify.annotations.Nullable;

import org.springframework.http.HttpRequest;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.context.SecurityContextHolderStrategy;

/**
 * A strategy for resolving a {@link Authentication principal} from an intercepted request
 * using the {@link SecurityContextHolder}.
 *
 * @author Steve Riesenberg
 * @since 6.4
 */
public class SecurityContextHolderPrincipalResolver implements OAuth2ClientHttpRequestInterceptor.PrincipalResolver {

	private final SecurityContextHolderStrategy securityContextHolderStrategy;

	/**
	 * Constructs a {@code SecurityContextHolderPrincipalResolver}.
	 */
	public SecurityContextHolderPrincipalResolver() {
		this(SecurityContextHolder.getContextHolderStrategy());
	}

	/**
	 * Constructs a {@code SecurityContextHolderPrincipalResolver} using the provided
	 * parameters.
	 * @param securityContextHolderStrategy the {@link SecurityContextHolderStrategy} to
	 * use for resolving the {@link Authentication principal}
	 */
	public SecurityContextHolderPrincipalResolver(SecurityContextHolderStrategy securityContextHolderStrategy) {
		this.securityContextHolderStrategy = securityContextHolderStrategy;
	}

	@Override
	public @Nullable Authentication resolve(HttpRequest request) {
		return this.securityContextHolderStrategy.getContext().getAuthentication();
	}

}
