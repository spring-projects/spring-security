/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.config.annotation.authentication.configurers.ldap;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import org.springframework.security.config.ObjectPostProcessor;
import org.springframework.security.config.annotation.authentication.builders.AuthenticationManagerBuilder;
import org.springframework.security.core.authority.mapping.NullAuthoritiesMapper;
import org.springframework.security.core.authority.mapping.SimpleAuthorityMapper;
import org.springframework.security.ldap.DefaultSpringSecurityContextSource;
import org.springframework.security.ldap.authentication.NullLdapAuthoritiesPopulator;
import org.springframework.security.ldap.userdetails.LdapAuthoritiesPopulator;
import org.springframework.test.util.ReflectionTestUtils;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

public class LdapAuthenticationProviderConfigurerTests {

	private LdapAuthenticationProviderConfigurer<AuthenticationManagerBuilder> configurer;

	@BeforeEach
	public void setUp() {
		this.configurer = new LdapAuthenticationProviderConfigurer<>();
	}

	// SEC-2557
	@Test
	public void getAuthoritiesMapper() throws Exception {
		assertThat(this.configurer.getAuthoritiesMapper()).isInstanceOf(SimpleAuthorityMapper.class);
		this.configurer.authoritiesMapper(new NullAuthoritiesMapper());
		assertThat(this.configurer.getAuthoritiesMapper()).isInstanceOf(NullAuthoritiesMapper.class);
	}

	@Test
	public void customAuthoritiesPopulator() throws Exception {
		assertThat(ReflectionTestUtils.getField(this.configurer, "ldapAuthoritiesPopulator")).isNull();
		this.configurer.ldapAuthoritiesPopulator(new NullLdapAuthoritiesPopulator());
		assertThat(ReflectionTestUtils.getField(this.configurer, "ldapAuthoritiesPopulator"))
			.isInstanceOf(NullLdapAuthoritiesPopulator.class);
	}

	@Test
	public void configureWhenObjectPostProcessorThenAuthoritiesPopulatorIsPostProcessed() {
		LdapAuthoritiesPopulator populator = mock(LdapAuthoritiesPopulator.class);
		assertThat(ReflectionTestUtils.getField(this.configurer, "ldapAuthoritiesPopulator")).isNull();
		this.configurer.contextSource(new DefaultSpringSecurityContextSource("ldap://localhost:389"));
		this.configurer.addObjectPostProcessor(new ObjectPostProcessor<LdapAuthoritiesPopulator>() {
			@Override
			public <O extends LdapAuthoritiesPopulator> O postProcess(O object) {
				return (O) populator;
			}
		});
		ReflectionTestUtils.invokeMethod(this.configurer, "getLdapAuthoritiesPopulator");
		assertThat(ReflectionTestUtils.getField(this.configurer, "ldapAuthoritiesPopulator")).isSameAs(populator);
	}

}
