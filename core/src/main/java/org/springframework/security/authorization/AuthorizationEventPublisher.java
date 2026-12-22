/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.authorization;

import java.util.function.Supplier;

import org.jspecify.annotations.Nullable;

import org.springframework.security.authorization.event.AuthorizationDeniedEvent;
import org.springframework.security.authorization.event.AuthorizationGrantedEvent;
import org.springframework.security.core.Authentication;

/**
 * A contract for publishing authorization events.
 *
 * @author Parikshit Dutta
 * @author Josh Cummings
 * @since 5.7
 * @see AuthorizationManager
 */
@FunctionalInterface
public interface AuthorizationEventPublisher {

	/**
	 * Publish the given details in the form of an event, typically
	 * {@link AuthorizationGrantedEvent} or {@link AuthorizationDeniedEvent}.
	 *
	 * Note that success events can be very noisy if enabled by default. Because of this
	 * implementations may choose to drop success events by default.
	 * @param authentication a {@link Supplier} for the current user
	 * @param object the secured object
	 * @param result {@link AuthorizationResult} the result about whether the user may
	 * access the secured object
	 * @param <T> the secured object's type
	 * @since 6.4
	 */
	<T> void publishAuthorizationEvent(Supplier<Authentication> authentication, T object,
			@Nullable AuthorizationResult result);

}
