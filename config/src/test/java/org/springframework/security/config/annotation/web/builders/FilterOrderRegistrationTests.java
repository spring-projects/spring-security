/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.config.annotation.web.builders;

import java.io.IOException;

import jakarta.servlet.Filter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import org.junit.jupiter.api.Test;

import org.springframework.security.web.access.channel.ChannelProcessingFilter;

import static org.assertj.core.api.Assertions.assertThat;

public class FilterOrderRegistrationTests {

	private final FilterOrderRegistration filterOrderRegistration = new FilterOrderRegistration();

	@Test
	public void putWhenNewFilterThenInsertCorrect() {
		int position = 153;
		this.filterOrderRegistration.put(MyFilter.class, position);
		Integer order = this.filterOrderRegistration.getOrder(MyFilter.class);
		assertThat(order).isEqualTo(position);
	}

	@Test
	public void putWhenCustomFilterAlreadyExistsThenDoesNotOverride() {
		int position = 160;
		this.filterOrderRegistration.put(MyFilter.class, position);
		this.filterOrderRegistration.put(MyFilter.class, 173);
		Integer order = this.filterOrderRegistration.getOrder(MyFilter.class);
		assertThat(order).isEqualTo(position);
	}

	@Test
	public void putWhenPredefinedFilterThenDoesNotOverride() {
		int position = 300;
		Integer predefinedFilterOrderBefore = this.filterOrderRegistration.getOrder(ChannelProcessingFilter.class);
		this.filterOrderRegistration.put(MyFilter.class, position);
		Integer myFilterOrder = this.filterOrderRegistration.getOrder(MyFilter.class);
		Integer predefinedFilterOrderAfter = this.filterOrderRegistration.getOrder(ChannelProcessingFilter.class);
		assertThat(myFilterOrder).isEqualTo(position);
		assertThat(predefinedFilterOrderAfter).isEqualTo(predefinedFilterOrderBefore).isEqualTo(position);
	}

	static class MyFilter implements Filter {

		@Override
		public void doFilter(ServletRequest servletRequest, ServletResponse servletResponse, FilterChain filterChain)
				throws IOException, ServletException {
			filterChain.doFilter(servletRequest, servletResponse);
		}

	}

}
