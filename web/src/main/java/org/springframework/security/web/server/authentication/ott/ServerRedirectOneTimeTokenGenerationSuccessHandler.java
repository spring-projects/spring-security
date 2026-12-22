/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.server.authentication.ott;

import java.net.URI;

import reactor.core.publisher.Mono;

import org.springframework.security.authentication.ott.OneTimeToken;
import org.springframework.security.web.server.DefaultServerRedirectStrategy;
import org.springframework.security.web.server.ServerRedirectStrategy;
import org.springframework.util.Assert;
import org.springframework.web.server.ServerWebExchange;

/**
 * A {@link ServerOneTimeTokenGenerationSuccessHandler} that performs a redirect to a
 * specific location.
 *
 * @author Max Batischev
 * @since 6.4
 */
public final class ServerRedirectOneTimeTokenGenerationSuccessHandler
		implements ServerOneTimeTokenGenerationSuccessHandler {

	private final ServerRedirectStrategy redirectStrategy = new DefaultServerRedirectStrategy();

	private final URI redirectUri;

	public ServerRedirectOneTimeTokenGenerationSuccessHandler(String redirectUri) {
		Assert.hasText(redirectUri, "redirectUri cannot be empty or null");
		this.redirectUri = URI.create(redirectUri);
	}

	@Override
	public Mono<Void> handle(ServerWebExchange exchange, OneTimeToken oneTimeToken) {
		return this.redirectStrategy.sendRedirect(exchange, this.redirectUri);
	}

}
