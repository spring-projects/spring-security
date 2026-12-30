/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.docs.reactive.configuration.toplevelcustomizerbean;

import org.jetbrains.annotations.NotNull;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.config.test.SpringTestContext;
import org.springframework.security.config.test.SpringTestContextExtension;
import org.springframework.test.web.reactive.server.WebTestClient;
import org.springframework.test.web.servlet.ResultMatcher;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;

/**
 *
 */
@ExtendWith(SpringTestContextExtension.class)
public class TopLevelCustomizerBeanTests {
	public final SpringTestContext spring = new SpringTestContext(this);

	@Autowired
	private WebTestClient webTest;


	@Test
	void headersCustomizer() throws Exception {
		this.spring.register(TopLevelCustomizerBeanConfiguration.class).autowire();
		// @formatter:off
		this.webTest
			.get()
			.uri("http://localhost/")
			.exchange()
			.expectHeader()
				.value("Content-Security-Policy", csp ->
						assertThat(csp).isEqualTo("object-src 'none'")
				);
		// @formatter:on
	}

	private static @NotNull ResultMatcher cspIsObjectSrcNone() {
		return header().string("Content-Security-Policy", "object-src 'none'");
	}
}
