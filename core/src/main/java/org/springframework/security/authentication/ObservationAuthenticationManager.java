/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.authentication;

import io.micrometer.observation.Observation;
import io.micrometer.observation.ObservationConvention;
import io.micrometer.observation.ObservationRegistry;

import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.util.Assert;

/**
 * An {@link AuthenticationManager} that observes the authentication.
 *
 * @author Josh Cummings
 * @since 6.0
 */
public final class ObservationAuthenticationManager implements AuthenticationManager {

	private final ObservationRegistry registry;

	private final AuthenticationManager delegate;

	private ObservationConvention<AuthenticationObservationContext> convention = new AuthenticationObservationConvention();

	public ObservationAuthenticationManager(ObservationRegistry registry, AuthenticationManager delegate) {
		Assert.notNull(registry, "observationRegistry cannot be null");
		Assert.notNull(delegate, "authenticationManager cannot be null");
		this.registry = registry;
		this.delegate = delegate;
	}

	@Override
	@SuppressWarnings("NullAway") // Dataflow analysis limitation
	public Authentication authenticate(Authentication authentication) throws AuthenticationException {
		AuthenticationObservationContext context = new AuthenticationObservationContext();
		context.setAuthenticationRequest(authentication);
		context.setAuthenticationManagerClass(this.delegate.getClass());
		return Observation.createNotStarted(this.convention, () -> context, this.registry).observe(() -> {
			Authentication result = this.delegate.authenticate(authentication);
			context.setAuthenticationResult(result);
			return result;
		});
	}

	/**
	 * Use the provided convention for reporting observation data.
	 * @param convention The provided convention
	 *
	 * @since 6.1
	 */
	public void setObservationConvention(ObservationConvention<AuthenticationObservationContext> convention) {
		Assert.notNull(convention, "The observation convention cannot be null");
		this.convention = convention;
	}

}
