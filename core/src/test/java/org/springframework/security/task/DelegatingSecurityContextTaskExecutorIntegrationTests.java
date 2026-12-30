/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.task;

import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ThreadFactory;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.DisabledOnJre;
import org.junit.jupiter.api.condition.JRE;

import org.springframework.core.task.TaskExecutor;
import org.springframework.core.task.VirtualThreadTaskExecutor;
import org.springframework.core.task.support.TaskExecutorAdapter;
import org.springframework.security.DelegatingSecurityContextTestUtils;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * @author Steve Riesenberg
 */
public class DelegatingSecurityContextTaskExecutorIntegrationTests {

	@Test
	public void executeWhenThreadFactoryIsPlatformThenSecurityContextPropagated() throws Exception {
		SecurityContext securityContext = executeAndReturn(Executors.defaultThreadFactory());
		assertThat(securityContext.getAuthentication()).isNotNull();
	}

	@Test
	@DisabledOnJre(JRE.JAVA_17)
	public void executeWhenThreadFactoryIsVirtualThenSecurityContextPropagated() throws Exception {
		SecurityContext securityContext = executeAndReturn(new VirtualThreadTaskExecutor().getVirtualThreadFactory());
		assertThat(securityContext.getAuthentication()).isNotNull();
	}

	private SecurityContext executeAndReturn(ThreadFactory threadFactory) throws Exception {
		// @formatter:off
		return DelegatingSecurityContextTestUtils.runAndReturn(threadFactory,
			this::createExecutor,
			TaskExecutor::execute
		);
		// @formatter:on
	}

	private DelegatingSecurityContextTaskExecutor createExecutor(ScheduledExecutorService delegate) {
		return new DelegatingSecurityContextTaskExecutor(new TaskExecutorAdapter(delegate), securityContext());
	}

	private static SecurityContext securityContext() {
		SecurityContext securityContext = SecurityContextHolder.createEmptyContext();
		securityContext.setAuthentication(new TestingAuthenticationToken("user", null));

		return securityContext;
	}

}
