/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */
package org.springframework.security.kt.docs.servlet.authorization.authzauthorizationmanagerfactory

import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.security.access.hierarchicalroles.RoleHierarchyImpl
import org.springframework.security.authentication.AuthenticationTrustResolverImpl
import org.springframework.security.authentication.TestingAuthenticationToken
import org.springframework.security.authorization.AuthorizationManagerFactory
import org.springframework.security.authorization.DefaultAuthorizationManagerFactory

/**
 * Documentation for [org.springframework.security.authorization.AuthorizationManagerFactory].
 *
 * @author Steve Riesenberg
 */
@Configuration(proxyBeanMethods = false)
class AuthorizationManagerFactoryConfiguration {
    // tag::config[]
    @Bean
    fun <T> authorizationManagerFactory(): AuthorizationManagerFactory<T> {
        val authorizationManagerFactory = DefaultAuthorizationManagerFactory<T>()
        authorizationManagerFactory.setTrustResolver(getAuthenticationTrustResolver())
        authorizationManagerFactory.setRoleHierarchy(getRoleHierarchy())
        authorizationManagerFactory.setRolePrefix("role_")

        return authorizationManagerFactory
    }
    // end::config[]

    private fun getAuthenticationTrustResolver(): AuthenticationTrustResolverImpl {
        val authenticationTrustResolver = AuthenticationTrustResolverImpl()
        authenticationTrustResolver.setAnonymousClass(Anonymous::class.java)
        authenticationTrustResolver.setRememberMeClass(RememberMe::class.java)

        return authenticationTrustResolver
    }

    private fun getRoleHierarchy(): RoleHierarchyImpl {
        return RoleHierarchyImpl.fromHierarchy("role_admin > role_user")
    }

    internal class Anonymous(principal: String) :
        TestingAuthenticationToken(principal, "", "role_anonymous")

    internal class RememberMe(principal: String) :
        TestingAuthenticationToken(principal, "", "role_rememberMe")
}
