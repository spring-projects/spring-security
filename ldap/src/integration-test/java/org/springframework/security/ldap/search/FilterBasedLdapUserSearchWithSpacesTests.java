/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.ldap.search;

import javax.naming.ldap.LdapName;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import org.springframework.beans.factory.DisposableBean;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.ldap.core.ContextSource;
import org.springframework.ldap.core.DirContextOperations;
import org.springframework.security.ldap.DefaultSpringSecurityContextSource;
import org.springframework.security.ldap.server.UnboundIdContainer;
import org.springframework.test.context.ContextConfiguration;
import org.springframework.test.context.junit.jupiter.SpringExtension;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Additional tests for {@link FilterBasedLdapUserSearch} with spaces in the base dn.
 *
 * @author Steve Riesenberg
 */
@ExtendWith(SpringExtension.class)
@ContextConfiguration(classes = FilterBasedLdapUserSearchWithSpacesTests.UnboundIdContainerWithSpacesConfig.class)
public class FilterBasedLdapUserSearchWithSpacesTests {

	@Autowired
	private DefaultSpringSecurityContextSource contextSource;

	// gh-9742
	@Test
	public void searchForUserWhenSpacesInBaseDnThenSuccess() throws Exception {
		FilterBasedLdapUserSearch locator = new FilterBasedLdapUserSearch("ou=space cadets", "(uid={0})",
				this.contextSource);
		locator.setSearchSubtree(false);
		locator.setSearchTimeLimit(0);
		locator.setDerefLinkFlag(false);

		DirContextOperations bob = locator.searchForUser("space cadet");
		assertThat(bob.getStringAttribute("uid")).isEqualTo("space cadet");
		assertThat(bob.getDn()).isEqualTo(new LdapName("uid=space cadet,ou=space cadets"));
	}

	@Configuration
	static class UnboundIdContainerWithSpacesConfig implements DisposableBean {

		private UnboundIdContainer container;

		@Bean
		UnboundIdContainer ldapContainer() {
			this.container = new UnboundIdContainer("dc=spring framework,dc=org",
					"classpath:test-server-with-spaces.ldif");
			this.container.setPort(0);
			return this.container;
		}

		@Bean
		ContextSource contextSource(UnboundIdContainer ldapContainer) {
			return new DefaultSpringSecurityContextSource(
					"ldap://127.0.0.1:" + ldapContainer.getPort() + "/dc=spring%20framework,dc=org");
		}

		@Override
		public void destroy() {
			this.container.stop();
		}

	}

}
