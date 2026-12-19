/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.config.annotation.web.configuration;

import java.lang.reflect.Method;

import org.junit.jupiter.api.Test;

import org.springframework.core.Ordered;
import org.springframework.core.annotation.OrderUtils;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.util.ClassUtils;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests for {@link OAuth2AuthorizationServerConfiguration}.
 *
 * @author Joe Grandja
 */
public class OAuth2AuthorizationServerConfigurationTests {

	@Test
	public void assertOrderHighestPrecedence() {
		Method authorizationServerSecurityFilterChainMethod = ClassUtils.getMethod(
				OAuth2AuthorizationServerConfiguration.class, "authorizationServerSecurityFilterChain",
				HttpSecurity.class);
		Integer order = OrderUtils.getOrder(authorizationServerSecurityFilterChainMethod);
		assertThat(order).isEqualTo(Ordered.HIGHEST_PRECEDENCE);
	}

}
