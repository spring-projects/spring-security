/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.client.web.reactive.function.client;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

import reactor.core.publisher.Mono;

import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.ReactiveSecurityContextHolder;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.web.reactive.function.client.ClientRequest;
import org.springframework.web.reactive.function.client.ClientResponse;
import org.springframework.web.reactive.function.client.ExchangeFunction;

import static org.mockito.Mockito.mock;

/**
 * @author Rob Winch
 * @author Evgeniy Cheban
 * @since 5.1
 */
public class MockExchangeFunction implements ExchangeFunction {

	private final AtomicReference<Authentication> authenticationCaptor = new AtomicReference<>();

	private List<ClientRequest> requests = new ArrayList<>();

	private ClientResponse response = mock(ClientResponse.class);

	public Authentication getCapturedAuthentication() {
		return this.authenticationCaptor.get();
	}

	public ClientRequest getRequest() {
		return this.requests.get(this.requests.size() - 1);
	}

	public List<ClientRequest> getRequests() {
		return this.requests;
	}

	public ClientResponse getResponse() {
		return this.response;
	}

	@Override
	public Mono<ClientResponse> exchange(ClientRequest request) {
		return Mono.defer(() -> {
			this.requests.add(request);
			return captureAuthentication().then(Mono.just(this.response));
		});
	}

	private Mono<Authentication> captureAuthentication() {
		return ReactiveSecurityContextHolder.getContext()
			.map(SecurityContext::getAuthentication)
			.doOnNext(this.authenticationCaptor::set);
	}

}
