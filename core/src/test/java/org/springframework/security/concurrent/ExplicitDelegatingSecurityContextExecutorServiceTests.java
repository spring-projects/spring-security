/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.concurrent;

import org.junit.jupiter.api.BeforeEach;

import org.springframework.security.core.context.SecurityContext;

/**
 * Tests Explicitly specifying the {@link SecurityContext} on
 * {@link DelegatingSecurityContextExecutorService}
 *
 * @author Rob Winch
 * @since 3.2
 *
 */
public class ExplicitDelegatingSecurityContextExecutorServiceTests
		extends AbstractDelegatingSecurityContextExecutorServiceTests {

	@BeforeEach
	public void setUp() throws Exception {
		super.explicitSecurityContextSetup();
	}

	@Override
	protected DelegatingSecurityContextExecutorService create() {
		return new DelegatingSecurityContextExecutorService(this.delegate, this.securityContext);
	}

}
