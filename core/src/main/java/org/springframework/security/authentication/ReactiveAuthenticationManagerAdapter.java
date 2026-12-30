/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.authentication;

import reactor.core.publisher.Mono;
import reactor.core.scheduler.Scheduler;
import reactor.core.scheduler.Schedulers;

import org.springframework.security.core.Authentication;
import org.springframework.util.Assert;

/**
 * Adapts an AuthenticationManager to the reactive APIs. This is somewhat necessary
 * because many of the ways that credentials are stored (i.e. JDBC, LDAP, etc) do not have
 * reactive implementations. What's more is it is generally considered best practice to
 * store passwords in a hash that is intentionally slow which would block ever request
 * from coming in unless it was put on another thread.
 *
 * @author Rob Winch
 * @author Tadaya Tsuyukubo
 * @since 5.0
 */
public class ReactiveAuthenticationManagerAdapter implements ReactiveAuthenticationManager {

	private final AuthenticationManager authenticationManager;

	private Scheduler scheduler = Schedulers.boundedElastic();

	public ReactiveAuthenticationManagerAdapter(AuthenticationManager authenticationManager) {
		Assert.notNull(authenticationManager, "authenticationManager cannot be null");
		this.authenticationManager = authenticationManager;
	}

	@Override
	public Mono<Authentication> authenticate(Authentication token) {
		// @formatter:off
		return Mono.just(token)
				.publishOn(this.scheduler)
				.flatMap(this::doAuthenticate)
				.filter(Authentication::isAuthenticated);
		// @formatter:on
	}

	private Mono<Authentication> doAuthenticate(Authentication authentication) {
		try {
			return Mono.just(this.authenticationManager.authenticate(authentication));
		}
		catch (Throwable ex) {
			return Mono.error(ex);
		}
	}

	/**
	 * Set a scheduler that will be published on to perform the authentication logic.
	 * @param scheduler a scheduler to be published on
	 * @throws IllegalArgumentException if the scheduler is {@code null}
	 */
	public void setScheduler(Scheduler scheduler) {
		Assert.notNull(scheduler, "scheduler cannot be null");
		this.scheduler = scheduler;
	}

}
