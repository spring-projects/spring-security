/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.client.oidc.server.session;

import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

import org.springframework.security.oauth2.client.oidc.authentication.logout.OidcLogoutToken;
import org.springframework.security.oauth2.client.oidc.session.InMemoryOidcSessionRegistry;
import org.springframework.security.oauth2.client.oidc.session.OidcSessionInformation;

/**
 * An in-memory implementation of
 * {@link org.springframework.security.oauth2.client.oidc.server.session.ReactiveOidcSessionRegistry}.
 *
 * @author Josh Cummings
 * @since 6.2
 */
public final class InMemoryReactiveOidcSessionRegistry implements ReactiveOidcSessionRegistry {

	private final InMemoryOidcSessionRegistry delegate = new InMemoryOidcSessionRegistry();

	@Override
	public Mono<Void> saveSessionInformation(OidcSessionInformation info) {
		this.delegate.saveSessionInformation(info);
		return Mono.empty();
	}

	@Override
	public Mono<OidcSessionInformation> removeSessionInformation(String clientSessionId) {
		return Mono.justOrEmpty(this.delegate.removeSessionInformation(clientSessionId));
	}

	@Override
	public Flux<OidcSessionInformation> removeSessionInformation(OidcLogoutToken token) {
		return Flux.fromIterable(this.delegate.removeSessionInformation(token));
	}

}
