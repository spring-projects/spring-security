/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.authentication.ott.reactive;

import reactor.core.publisher.Mono;

import org.springframework.security.authentication.ott.GenerateOneTimeTokenRequest;
import org.springframework.security.authentication.ott.OneTimeToken;
import org.springframework.security.authentication.ott.OneTimeTokenAuthenticationToken;

/**
 * Reactive interface for generating and consuming one-time tokens.
 *
 * @author Max Batischev
 * @since 6.4
 */
public interface ReactiveOneTimeTokenService {

	/**
	 * Generates a one-time token based on the provided generate request.
	 * @param request the generate request containing the necessary information to
	 * generate the token
	 * @return the generated {@link OneTimeToken}.
	 */
	Mono<OneTimeToken> generate(GenerateOneTimeTokenRequest request);

	/**
	 * Consumes a one-time token based on the provided authentication token.
	 * @param authenticationToken the authentication token containing the one-time token
	 * value to be consumed
	 * @return the consumed {@link OneTimeToken} or empty Mono if the token is invalid
	 */
	Mono<OneTimeToken> consume(OneTimeTokenAuthenticationToken authenticationToken);

}
