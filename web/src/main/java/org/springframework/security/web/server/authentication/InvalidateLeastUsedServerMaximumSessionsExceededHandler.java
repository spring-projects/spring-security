/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.server.authentication;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;

import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

import org.springframework.security.core.session.ReactiveSessionInformation;
import org.springframework.util.Assert;
import org.springframework.web.server.session.WebSessionStore;

/**
 * Implementation of {@link ServerMaximumSessionsExceededHandler} that invalidates the
 * least recently used {@link ReactiveSessionInformation} and removes the related sessions
 * from the {@link WebSessionStore}. It only invalidates the amount of sessions that
 * exceed the maximum allowed. For example, if the maximum was exceeded by 1, only the
 * least recently used session will be invalidated.
 *
 * @author Marcus da Coregio
 * @since 6.3
 */
public final class InvalidateLeastUsedServerMaximumSessionsExceededHandler
		implements ServerMaximumSessionsExceededHandler {

	private final WebSessionStore webSessionStore;

	public InvalidateLeastUsedServerMaximumSessionsExceededHandler(WebSessionStore webSessionStore) {
		Assert.notNull(webSessionStore, "webSessionStore cannot be null");
		this.webSessionStore = webSessionStore;
	}

	@Override
	public Mono<Void> handle(MaximumSessionsContext context) {
		List<ReactiveSessionInformation> sessions = new ArrayList<>(context.getSessions());
		sessions.removeIf((session) -> session.getSessionId().equals(context.getCurrentSession().getId()));
		sessions.sort(Comparator.comparing(ReactiveSessionInformation::getLastAccessTime));
		int maximumSessionsExceededBy = sessions.size() - context.getMaximumSessionsAllowed() + 1;
		List<ReactiveSessionInformation> leastRecentlyUsedSessionsToInvalidate = sessions.subList(0,
				maximumSessionsExceededBy);

		return Flux.fromIterable(leastRecentlyUsedSessionsToInvalidate)
			.flatMap((toInvalidate) -> toInvalidate.invalidate().thenReturn(toInvalidate))
			.flatMap((toInvalidate) -> this.webSessionStore.removeSession(toInvalidate.getSessionId()))
			.then();
	}

}
