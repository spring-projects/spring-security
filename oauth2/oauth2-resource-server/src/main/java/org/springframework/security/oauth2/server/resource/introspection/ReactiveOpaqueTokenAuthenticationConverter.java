/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.server.resource.introspection;

import reactor.core.publisher.Mono;

import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.OAuth2AuthenticatedPrincipal;

/**
 * Convert a successful introspection result into an authentication result.
 *
 * @author Jerome Wacongne &lt;ch4mp@c4-soft.com&gt;
 * @since 5.8
 */
@FunctionalInterface
public interface ReactiveOpaqueTokenAuthenticationConverter {

	/**
	 * Converts a successful introspection result into an authentication result.
	 * @param introspectedToken the bearer token used to perform token introspection
	 * @param authenticatedPrincipal the result of token introspection
	 * @return an {@link Authentication} instance
	 */
	Mono<Authentication> convert(String introspectedToken, OAuth2AuthenticatedPrincipal authenticatedPrincipal);

}
