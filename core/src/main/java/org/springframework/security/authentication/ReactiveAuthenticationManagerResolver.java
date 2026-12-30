/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.authentication;

import reactor.core.publisher.Mono;

/**
 * An interface for resolving a {@link ReactiveAuthenticationManager} based on the
 * provided context.
 *
 * @author Rafiullah Hamedy
 * @since 5.2
 */
@FunctionalInterface
public interface ReactiveAuthenticationManagerResolver<C> {

	Mono<ReactiveAuthenticationManager> resolve(C context);

}
