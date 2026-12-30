/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.concurrent;

import org.junit.jupiter.api.BeforeEach;

import org.springframework.security.core.context.SecurityContext;

/**
 * Tests Explicitly specifying the {@link SecurityContext} on
 * {@link DelegatingSecurityContextScheduledExecutorService}
 *
 * @author Rob Winch
 * @since 3.2
 *
 */
public class ExplicitDelegatingSecurityContextScheduledExecutorServiceTests
		extends AbstractDelegatingSecurityContextScheduledExecutorServiceTests {

	@BeforeEach
	public void setUp() throws Exception {
		this.explicitSecurityContextSetup();
	}

	@Override
	protected DelegatingSecurityContextScheduledExecutorService create() {
		return new DelegatingSecurityContextScheduledExecutorService(this.delegate, this.securityContext);
	}

}
