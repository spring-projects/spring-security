/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.task;

import java.util.concurrent.Executor;

import org.junit.jupiter.api.BeforeEach;
import org.mockito.Mock;

import org.springframework.core.task.TaskExecutor;
import org.springframework.security.concurrent.AbstractDelegatingSecurityContextExecutorTests;
import org.springframework.security.concurrent.DelegatingSecurityContextExecutor;
import org.springframework.security.core.context.SecurityContext;

/**
 * Tests using an explicit {@link SecurityContext} on
 * {@link DelegatingSecurityContextExecutor}
 *
 * @author Rob Winch
 * @since 3.2
 *
 */
public class ExplicitDelegatingSecurityContextTaskExecutorTests extends AbstractDelegatingSecurityContextExecutorTests {

	@Mock
	private TaskExecutor taskExecutorDelegate;

	@BeforeEach
	public void setUp() throws Exception {
		explicitSecurityContextSetup();
	}

	@Override
	protected Executor getExecutor() {
		return this.taskExecutorDelegate;
	}

	@Override
	protected DelegatingSecurityContextExecutor create() {
		return new DelegatingSecurityContextTaskExecutor(this.taskExecutorDelegate, this.securityContext);
	}

}
