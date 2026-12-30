/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.authentication;

import io.micrometer.observation.Observation;
import org.jspecify.annotations.Nullable;

import org.springframework.security.core.Authentication;
import org.springframework.util.Assert;

/**
 * An {@link Observation.Context} used during authentications.
 *
 * @author Josh Cummings
 * @since 6.0
 */
public class AuthenticationObservationContext extends Observation.Context {

	private @Nullable Authentication authenticationRequest;

	private @Nullable Class<?> authenticationManager;

	private @Nullable Authentication authenticationResult;

	/**
	 * Get the {@link Authentication} request that was observed.
	 * @return the observed {@link Authentication} request
	 */
	public @Nullable Authentication getAuthenticationRequest() {
		return this.authenticationRequest;
	}

	/**
	 * Set the {@link Authentication} request that was observed.
	 * @param authenticationRequest the observed {@link Authentication} request
	 */
	public void setAuthenticationRequest(Authentication authenticationRequest) {
		Assert.notNull(authenticationRequest, "authenticationRequest cannot be null");
		this.authenticationRequest = authenticationRequest;
	}

	/**
	 * Get the {@link Authentication} result that was observed
	 *
	 * <p>
	 * Note that if authentication failed, no {@link Authentication} result can be
	 * observed. In that case, this returns {@code null}.
	 * @return any observed {@link Authentication} result, {@code null} otherwise
	 */
	public @Nullable Authentication getAuthenticationResult() {
		return this.authenticationResult;
	}

	/**
	 * Set the {@link Authentication} result that was observed.
	 * @param authenticationResult the observed {@link Authentication} result
	 */
	public void setAuthenticationResult(Authentication authenticationResult) {
		this.authenticationResult = authenticationResult;
	}

	/**
	 * Get the {@link AuthenticationManager} class that processed the authentication.
	 * @return the observed {@link AuthenticationManager} class
	 */
	public @Nullable Class<?> getAuthenticationManagerClass() {
		return this.authenticationManager;
	}

	/**
	 * Set the {@link AuthenticationManager} class that processed the authentication.
	 * @param authenticationManagerClass the observed {@link AuthenticationManager} class
	 */
	public void setAuthenticationManagerClass(Class<?> authenticationManagerClass) {
		Assert.notNull(authenticationManagerClass, "authenticationManagerClass class cannot be null");
		this.authenticationManager = authenticationManagerClass;
	}

}
