/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web;

import java.util.concurrent.CountDownLatch;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import org.springframework.core.task.SimpleAsyncTaskExecutor;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;
import org.springframework.security.web.server.ServerWebExchangeThreadLocalAccessor;
import org.springframework.web.server.ServerWebExchange;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

/**
 * Tests for {@link ServerWebExchangeThreadLocalAccessor}.
 *
 * @author Steve Riesenberg
 */
public class ServerWebExchangeThreadLocalAccessorTests {

	private ServerWebExchangeThreadLocalAccessor threadLocalAccessor;

	private ServerWebExchange exchange;

	@BeforeEach
	public void setUp() {
		this.threadLocalAccessor = new ServerWebExchangeThreadLocalAccessor();
		this.exchange = MockServerWebExchange.builder(MockServerHttpRequest.get("/")).build();
	}

	@AfterEach
	public void tearDown() {
		this.threadLocalAccessor.setValue();
	}

	@Test
	public void keyAlwaysReturnsServerWebExchangeClass() {
		assertThat(this.threadLocalAccessor.key()).isEqualTo(ServerWebExchange.class);
	}

	@Test
	public void getValueWhenThreadLocalNotSetThenReturnsNull() {
		assertThat(this.threadLocalAccessor.getValue()).isNull();
	}

	@Test
	public void getValueWhenThreadLocalSetThenReturnsServerWebExchange() {
		this.threadLocalAccessor.setValue(this.exchange);
		assertThat(this.threadLocalAccessor.getValue()).isSameAs(this.exchange);
	}

	@Test
	public void getValueWhenThreadLocalSetOnAnotherThreadThenReturnsNull() throws InterruptedException {
		CountDownLatch threadLocalSet = new CountDownLatch(1);
		CountDownLatch threadLocalRead = new CountDownLatch(1);
		CountDownLatch threadLocalCleared = new CountDownLatch(1);

		Runnable task = () -> {
			this.threadLocalAccessor.setValue(this.exchange);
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
			.withMessage("exchange cannot be null");
		// @formatter:on
	}

	@Test
	public void setValueWhenThreadLocalSetThenClearsThreadLocal() {
		this.threadLocalAccessor.setValue(this.exchange);
		assertThat(this.threadLocalAccessor.getValue()).isSameAs(this.exchange);

		this.threadLocalAccessor.setValue();
		assertThat(this.threadLocalAccessor.getValue()).isNull();
	}

}
