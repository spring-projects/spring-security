/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.docs.reactive.configuration.serverhttpsecuritycustomizerbean;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.config.test.SpringTestContext;
import org.springframework.security.config.test.SpringTestContextExtension;
import org.springframework.test.web.reactive.server.WebTestClient;

import static org.assertj.core.api.Assertions.assertThat;

/**
 *
 */
@ExtendWith(SpringTestContextExtension.class)
public class ServerHttpSecurityCustomizerBeanTests {
	public final SpringTestContext spring = new SpringTestContext(this);

	@Autowired
	private WebTestClient webTest;

	@Test
	void httpSecurityCustomizer() throws Exception {
		this.spring.register(
				ServerHttpSecurityCustomizerBeanConfiguration.class).autowire();
		// @formatter:off
		this.webTest
			.get()
			.uri("http://localhost/")
			.exchange()
			.expectHeader().location("https://localhost/")
			.expectHeader()
				.value("Content-Security-Policy", csp ->
					assertThat(csp).isEqualTo("object-src 'none'")
				);
		// @formatter:on
	}

}
