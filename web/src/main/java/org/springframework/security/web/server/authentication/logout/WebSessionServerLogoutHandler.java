/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.server.authentication.logout;

import reactor.core.publisher.Mono;

import org.springframework.security.core.Authentication;
import org.springframework.security.web.server.WebFilterExchange;
import org.springframework.web.server.WebSession;

/**
 * A {@link ServerLogoutHandler} which invalidates the active {@link WebSession}.
 *
 * @author Bogdan Ilchyshyn
 * @since 5.6
 */
public class WebSessionServerLogoutHandler implements ServerLogoutHandler {

	@Override
	public Mono<Void> logout(WebFilterExchange exchange, Authentication authentication) {
		return exchange.getExchange().getSession().flatMap(WebSession::invalidate);
	}

}
