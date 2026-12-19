/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.server.authentication.ott;

import reactor.core.publisher.Mono;

import org.springframework.security.authentication.ott.GenerateOneTimeTokenRequest;
import org.springframework.web.server.ServerWebExchange;

/**
 * A strategy for resolving a {@link GenerateOneTimeTokenRequest} from the
 * {@link ServerWebExchange}.
 *
 * @author Max Batischev
 * @since 6.5
 */
public interface ServerGenerateOneTimeTokenRequestResolver {

	/**
	 * Resolves {@link GenerateOneTimeTokenRequest} from {@link ServerWebExchange}.
	 * @param exchange {@link ServerWebExchange} to resolve
	 * @return {@link GenerateOneTimeTokenRequest}
	 */
	Mono<GenerateOneTimeTokenRequest> resolve(ServerWebExchange exchange);

}
