/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.core.context;

import java.util.concurrent.CountDownLatch;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import reactor.core.publisher.Mono;

import org.springframework.core.task.SimpleAsyncTaskExecutor;
import org.springframework.security.authentication.TestingAuthenticationToken;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

/**
 * Tests for {@link ReactiveSecurityContextHolderThreadLocalAccessor}.
 *
 * @author Steve Riesenberg
 */
public class ReactiveSecurityContextHolderThreadLocalAccessorTests {

	private ReactiveSecurityContextHolderThreadLocalAccessor threadLocalAccessor;

	@BeforeEach
	public void setUp() {
		this.threadLocalAccessor = new ReactiveSecurityContextHolderThreadLocalAccessor();
	}

	@AfterEach
	public void tearDown() {
		this.threadLocalAccessor.setValue();
	}

	@Test
	public void keyAlwaysReturnsSecurityContextClass() {
		assertThat(this.threadLocalAccessor.key()).isEqualTo(SecurityContext.class);
	}

	@Test
	public void getValueWhenThreadLocalNotSetThenReturnsNull() {
		assertThat(this.threadLocalAccessor.getValue()).isNull();
	}

	@Test
	public void getValueWhenThreadLocalSetThenReturnsSecurityContextMono() {
		SecurityContext securityContext = SecurityContextHolder.createEmptyContext();
		securityContext.setAuthentication(new TestingAuthenticationToken("user", "password"));
		Mono<SecurityContext> mono = Mono.just(securityContext);
		this.threadLocalAccessor.setValue(mono);

		assertThat(this.threadLocalAccessor.getValue()).isSameAs(mono);
	}

	@Test
	public void getValueWhenThreadLocalSetOnAnotherThreadThenReturnsNull() throws InterruptedException {
		CountDownLatch threadLocalSet = new CountDownLatch(1);
		CountDownLatch threadLocalRead = new CountDownLatch(1);
		CountDownLatch threadLocalCleared = new CountDownLatch(1);

		Runnable task = () -> {
			SecurityContext securityContext = SecurityContextHolder.createEmptyContext();
			securityContext.setAuthentication(new TestingAuthenticationToken("user", "password"));
			Mono<SecurityContext> mono = Mono.just(securityContext);
			this.threadLocalAccessor.setValue(mono);
			threadLocalSet.countDown();
			try {
				threadLocalRead.await();
			}
			catch (InterruptedException ignored) {
			}
			finally {
				this.threadLocalAccessor.setValue();
				threadLocalCleared.countDown();
			}
		};
		try (SimpleAsyncTaskExecutor taskExecutor = new SimpleAsyncTaskExecutor()) {
			taskExecutor.execute(task);
			threadLocalSet.await();
			assertThat(this.threadLocalAccessor.getValue()).isNull();
			threadLocalRead.countDown();
			threadLocalCleared.await();
		}
	}

	@Test
	public void setValueWhenNullThenThrowsIllegalArgumentException() {
		// @formatter:off
		assertThatIllegalArgumentException()
			.isThrownBy(() -> this.threadLocalAccessor.setValue(null))
			.withMessage("securityContext cannot be null");
		// @formatter:on
	}

	@Test
	public void setValueWhenThreadLocalSetThenClearsThreadLocal() {
		SecurityContext securityContext = SecurityContextHolder.createEmptyContext();
		securityContext.setAuthentication(new TestingAuthenticationToken("user", "password"));
		Mono<SecurityContext> mono = Mono.just(securityContext);
		this.threadLocalAccessor.setValue(mono);
		assertThat(this.threadLocalAccessor.getValue()).isSameAs(mono);

		this.threadLocalAccessor.setValue();
		assertThat(this.threadLocalAccessor.getValue()).isNull();
	}

}
