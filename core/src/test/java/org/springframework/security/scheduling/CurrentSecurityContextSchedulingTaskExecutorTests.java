/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.scheduling;

import org.junit.jupiter.api.BeforeEach;

import org.springframework.security.core.context.SecurityContext;

/**
 * Tests using the current {@link SecurityContext} on
 * {@link DelegatingSecurityContextSchedulingTaskExecutor}
 *
 * @author Rob Winch
 * @since 3.2
 *
 */
public class CurrentSecurityContextSchedulingTaskExecutorTests
		extends AbstractSecurityContextSchedulingTaskExecutorTests {

	@BeforeEach
	public void setUp() throws Exception {
		currentSecurityContextSetup();
	}

	@Override
	protected DelegatingSecurityContextSchedulingTaskExecutor create() {
		return new DelegatingSecurityContextSchedulingTaskExecutor(this.taskExecutorDelegate);
	}

}
