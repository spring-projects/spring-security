/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.authorization;

import org.jspecify.annotations.Nullable;
import reactor.core.publisher.Mono;

import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.Authentication;

/**
 * A reactive authorization manager which can determine if an {@link Authentication} has
 * access to a specific object.
 *
 * @param <T> the type of object that the authorization check is being done on.
 * @author Rob Winch
 * @since 5.0
 */
public interface ReactiveAuthorizationManager<T extends @Nullable Object> {

	/**
	 * Determines if access should be granted for a specific authentication and object.
	 * @param authentication the Authentication to check
	 * @param object the object to check
	 * @return an empty Mono if authorization is granted or a Mono error if access is
	 * denied
	 */
	default Mono<Void> verify(Mono<Authentication> authentication, T object) {
		// @formatter:off
		return authorize(authentication, object)
				.filter(AuthorizationResult::isGranted)
				.switchIfEmpty(Mono.defer(() -> Mono.error(new AccessDeniedException("Access Denied"))))
				.flatMap((decision) -> Mono.empty());
		// @formatter:on
	}

	/**
	 * Determines if access is granted for a specific authentication and object.
	 * @param authentication the Authentication to authorize
	 * @param object the object to check
	 * @return an decision or empty Mono if no decision could be made.
	 * @since 6.4
	 */
	Mono<AuthorizationResult> authorize(Mono<Authentication> authentication, T object);

}
