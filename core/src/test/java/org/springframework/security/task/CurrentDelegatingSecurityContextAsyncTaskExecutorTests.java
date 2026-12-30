/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.task;

import org.junit.jupiter.api.BeforeEach;

import org.springframework.security.core.context.SecurityContext;

/**
 * Tests using the current {@link SecurityContext} on
 * {@link DelegatingSecurityContextAsyncTaskExecutor}
 *
 * @author Rob Winch
 * @since 3.2
 *
 */
public class CurrentDelegatingSecurityContextAsyncTaskExecutorTests
		extends AbstractDelegatingSecurityContextAsyncTaskExecutorTests {

	@BeforeEach
	public void setUp() throws Exception {
		currentSecurityContextSetup();
	}

	@Override
	protected DelegatingSecurityContextAsyncTaskExecutor create() {
		return new DelegatingSecurityContextAsyncTaskExecutor(this.taskExecutorDelegate);
	}

}
