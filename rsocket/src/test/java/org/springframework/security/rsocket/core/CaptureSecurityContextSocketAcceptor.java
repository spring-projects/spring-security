/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.rsocket.core;

import io.rsocket.ConnectionSetupPayload;
import io.rsocket.RSocket;
import io.rsocket.SocketAcceptor;
import reactor.core.publisher.Mono;

import org.springframework.security.core.context.ReactiveSecurityContextHolder;
import org.springframework.security.core.context.SecurityContext;

/**
 * A {@link SocketAcceptor} that captures the {@link SecurityContext} and then continues
 * with the {@link RSocket}
 *
 * @author Rob Winch
 */
class CaptureSecurityContextSocketAcceptor implements SocketAcceptor {

	private final RSocket accept;

	private SecurityContext securityContext;

	CaptureSecurityContextSocketAcceptor(RSocket accept) {
		this.accept = accept;
	}

	@Override
	public Mono<RSocket> accept(ConnectionSetupPayload setup, RSocket sendingSocket) {
		return ReactiveSecurityContextHolder.getContext()
			.doOnNext((securityContext) -> this.securityContext = securityContext)
			.thenReturn(this.accept);
	}

	SecurityContext getSecurityContext() {
		return this.securityContext;
	}

}
