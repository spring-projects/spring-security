/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.docs.servlet.authorization.authzauthorizationmanagerfactory;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.access.hierarchicalroles.RoleHierarchyImpl;
import org.springframework.security.authentication.AuthenticationTrustResolverImpl;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.authorization.AuthorizationManagerFactory;
import org.springframework.security.authorization.DefaultAuthorizationManagerFactory;

/**
 * Documentation for {@link AuthorizationManagerFactory}.
 *
 * @author Steve Riesenberg
 */
@Configuration(proxyBeanMethods = false)
public class AuthorizationManagerFactoryConfiguration {

	// tag::config[]
	@Bean
	<T> AuthorizationManagerFactory<T> authorizationManagerFactory() {
		DefaultAuthorizationManagerFactory<T> authorizationManagerFactory =
				new DefaultAuthorizationManagerFactory<>();
		authorizationManagerFactory.setTrustResolver(getAuthenticationTrustResolver());
		authorizationManagerFactory.setRoleHierarchy(getRoleHierarchy());
		authorizationManagerFactory.setRolePrefix("role_");

		return authorizationManagerFactory;
	}
	// end::config[]

	private static AuthenticationTrustResolverImpl getAuthenticationTrustResolver() {
		AuthenticationTrustResolverImpl authenticationTrustResolver =
				new AuthenticationTrustResolverImpl();
		authenticationTrustResolver.setAnonymousClass(Anonymous.class);
		authenticationTrustResolver.setRememberMeClass(RememberMe.class);

		return authenticationTrustResolver;
	}

	private static RoleHierarchyImpl getRoleHierarchy() {
		return RoleHierarchyImpl.fromHierarchy("role_admin > role_user");
	}

	static class Anonymous extends TestingAuthenticationToken {

		Anonymous(String principal) {
			super(principal, "", "role_anonymous");
		}

	}

	static class RememberMe extends TestingAuthenticationToken {

		RememberMe(String principal) {
			super(principal, "", "role_rememberMe");
		}

	}

}
