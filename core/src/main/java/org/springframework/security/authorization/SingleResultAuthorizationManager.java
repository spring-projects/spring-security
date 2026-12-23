/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.authorization;

import java.util.function.Supplier;

import org.jspecify.annotations.Nullable;

import org.springframework.security.core.Authentication;
import org.springframework.util.Assert;

/**
 * An {@link AuthorizationManager} which creates permit-all and deny-all
 * {@link AuthorizationManager} instances.
 *
 * @author Max Batischev
 * @since 6.5
 */
public final class SingleResultAuthorizationManager<C> implements AuthorizationManager<C> {

	private static final SingleResultAuthorizationManager<?> DENY_MANAGER = new SingleResultAuthorizationManager<>(
			new AuthorizationDecision(false));

	private static final SingleResultAuthorizationManager<?> PERMIT_MANAGER = new SingleResultAuthorizationManager<>(
			new AuthorizationDecision(true));

	private final AuthorizationResult result;

	public SingleResultAuthorizationManager(AuthorizationResult result) {
		Assert.notNull(result, "result cannot be null");
		this.result = result;
	}

	@Override
	public AuthorizationResult authorize(Supplier<? extends @Nullable Authentication> authentication, C object) {
		if (!(this.result instanceof AuthorizationDecision)) {
			throw new IllegalArgumentException("result should be AuthorizationDecision");
		}
		return this.result;
	}

	@SuppressWarnings("unchecked")
	public static <C> SingleResultAuthorizationManager<C> denyAll() {
		return (SingleResultAuthorizationManager<C>) DENY_MANAGER;
	}

	@SuppressWarnings("unchecked")
	public static <C> SingleResultAuthorizationManager<C> permitAll() {
		return (SingleResultAuthorizationManager<C>) PERMIT_MANAGER;
	}

	@Override
	public String toString() {
		return "SingleResultAuthorizationManager[granted=" + this.result.isGranted() + "]";
	}

}
