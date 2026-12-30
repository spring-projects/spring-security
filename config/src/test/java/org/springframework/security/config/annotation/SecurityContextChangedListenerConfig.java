/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.config.annotation;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.MockSecurityContextHolderStrategy;
import org.springframework.security.core.context.ListeningSecurityContextHolderStrategy;
import org.springframework.security.core.context.SecurityContextChangedListener;
import org.springframework.security.core.context.SecurityContextHolderStrategy;

import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.spy;

@Configuration
public class SecurityContextChangedListenerConfig {

	private SecurityContextHolderStrategy strategy = new MockSecurityContextHolderStrategy();

	private SecurityContextChangedListener listener = mock(SecurityContextChangedListener.class);

	@Bean
	SecurityContextHolderStrategy securityContextHolderStrategy() {
		return spy(new ListeningSecurityContextHolderStrategy(this.strategy, this.listener));
	}

	@Bean
	SecurityContextChangedListener securityContextChangedListener() {
		return this.listener;
	}

}
