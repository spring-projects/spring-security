/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.core.session;

import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

/**
 * Maintains a registry of {@link ReactiveSessionInformation} instances.
 *
 * @author Marcus da Coregio
 * @since 6.3
 */
public interface ReactiveSessionRegistry {

	/**
	 * Gets all the known {@link ReactiveSessionInformation} instances for the specified
	 * principal.
	 * @param principal the principal
	 * @return the {@link ReactiveSessionInformation} instances associated with the
	 * principal
	 */
	Flux<ReactiveSessionInformation> getAllSessions(Object principal);

	/**
	 * Saves the {@link ReactiveSessionInformation}.
	 * @param information the {@link ReactiveSessionInformation} to save
	 * @return a {@link Mono} that completes when the session is saved
	 */
	Mono<Void> saveSessionInformation(ReactiveSessionInformation information);

	/**
	 * Gets the {@link ReactiveSessionInformation} for the specified session identifier.
	 * @param sessionId the session identifier
	 * @return the {@link ReactiveSessionInformation} for the session.
	 */
	Mono<ReactiveSessionInformation> getSessionInformation(String sessionId);

	/**
	 * Removes the specified session from the registry.
	 * @param sessionId the session identifier
	 * @return a {@link Mono} that completes when the session is removed
	 */
	Mono<ReactiveSessionInformation> removeSessionInformation(String sessionId);

	/**
	 * Updates the last accessed time of the {@link ReactiveSessionInformation}.
	 * @param sessionId the session identifier
	 * @return a {@link Mono} that completes when the session is updated
	 */
	Mono<ReactiveSessionInformation> updateLastAccessTime(String sessionId);

}
