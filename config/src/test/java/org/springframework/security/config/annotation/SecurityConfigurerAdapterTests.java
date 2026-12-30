/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.config.annotation;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import org.springframework.core.Ordered;
import org.springframework.security.config.ObjectPostProcessor;

import static org.assertj.core.api.Assertions.assertThat;

public class SecurityConfigurerAdapterTests {

	ConcereteSecurityConfigurerAdapter adapter;

	@BeforeEach
	public void setup() {
		this.adapter = new ConcereteSecurityConfigurerAdapter();
	}

	@Test
	public void postProcessObjectPostProcessorsAreSorted() {
		this.adapter.addObjectPostProcessor(new OrderedObjectPostProcessor(Ordered.LOWEST_PRECEDENCE));
		this.adapter.addObjectPostProcessor(new OrderedObjectPostProcessor(Ordered.HIGHEST_PRECEDENCE));
		assertThat(this.adapter.postProcess("hi"))
			.isEqualTo("hi " + Ordered.HIGHEST_PRECEDENCE + " " + Ordered.LOWEST_PRECEDENCE);
	}

	static class OrderedObjectPostProcessor implements ObjectPostProcessor<String>, Ordered {

		private final int order;

		OrderedObjectPostProcessor(int order) {
			this.order = order;
		}

		@Override
		public int getOrder() {
			return this.order;
		}

		@Override
		@SuppressWarnings("unchecked")
		public String postProcess(String object) {
			return object + " " + this.order;
		}

	}

}
