/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.ldap;

import org.springframework.beans.factory.DisposableBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.ldap.core.ContextSource;
import org.springframework.security.ldap.server.UnboundIdContainer;

/**
 * Configuration for an embedded UnboundID LDAP server used in integration tests.
 *
 * @author Eddú Meléndez
 */
@Configuration
public class UnboundIdContainerConfig implements DisposableBean {

	private UnboundIdContainer container;

	@Bean
	UnboundIdContainer ldapContainer() {
		this.container = new UnboundIdContainer("dc=springframework,dc=org", "classpath:test-server.ldif");
		this.container.setPort(0);
		return this.container;
	}

	@Bean
	ContextSource contextSource(UnboundIdContainer ldapContainer) {
		return new DefaultSpringSecurityContextSource(
				"ldap://127.0.0.1:" + ldapContainer.getPort() + "/dc=springframework,dc=org");
	}

	@Override
	public void destroy() {
		this.container.stop();
	}

}
