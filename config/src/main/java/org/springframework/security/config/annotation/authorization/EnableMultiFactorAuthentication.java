/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.config.annotation.authorization;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

import org.springframework.context.annotation.Import;
import org.springframework.security.authorization.DefaultAuthorizationManagerFactory;

/**
 * Enables Multi-Factor Authentication (MFA) support within Spring Security.
 *
 * When {@link #authorities()} is specified creates a
 * {@link DefaultAuthorizationManagerFactory} as a Bean with the {@link #authorities()}
 * specified as additional required authorities. When {@link #when()} is
 * {@link MultiFactorCondition#WEBAUTHN_REGISTERED}, {@link #authorities()} must include
 * {@link org.springframework.security.core.authority.FactorGrantedAuthority#WEBAUTHN_AUTHORITY};
 * otherwise an {@link IllegalArgumentException} is thrown during configuration
 * processing. When {@link #when()} is not specified (default is an empty array), no such
 * requirement applies. The configuration will be picked up by both
 * {@link org.springframework.security.config.annotation.web.configuration.EnableWebSecurity}
 * and
 * {@link org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity}.
 *
 * <pre>

 * &#64;Configuration
 * &#64;EnableMultiFactorAuthentication(authorities = { GrantedAuthorities.FACTOR_OTT, GrantedAuthorities.FACTOR_PASSWORD })
 * public class MyConfiguration {
 *     // ...
 * }
 * </pre>
 *
 * <p>
 * You can also publish one or more
 * {@code Customizer<AdditionalRequiredFactorsBuilder<Object>>} beans to further customize
 * the {@link DefaultAuthorizationManagerFactory}. For example, conditionally applying MFA
 * for specific users:
 *
 * <pre>
 * &#64;Bean
 * Customizer&lt;AuthorizationManagerFactories.AdditionalRequiredFactorsBuilder&lt;Object&gt;&gt; additionalRequiredFactorsCustomizer() {
 *     return (builder) -&gt; builder.when((auth) -&gt; "admin".equals(auth.getName()));
 * }
 * </pre>
 *
 * NOTE: At this time reactive applications do not support MFA and thus are not impacted.
 * This will likely be enhanced in the future.
 *
 * @author Rob Winch
 * @since 7.0
 */
@Retention(RetentionPolicy.RUNTIME)
@Target(ElementType.TYPE)
@Documented
@Import(MultiFactorAuthenticationSelector.class)
public @interface EnableMultiFactorAuthentication {

	/**
	 * The additional authorities that are required.
	 * @return the additional authorities that are required (e.g. {
	 * FactorGrantedAuthority.FACTOR_OTT, FactorGrantedAuthority.FACTOR_PASSWORD }). Can
	 * be null or an empty array if no additional authorities are required (if
	 * authorization rules are not globally requiring MFA).
	 * @see org.springframework.security.core.authority.FactorGrantedAuthority
	 */
	String[] authorities();

	/**
	 * The conditions under which multi-factor authentication is required.
	 * <p>
	 * When multiple conditions are specified, they are applied as an AND (all conditions
	 * must be met).
	 * @return the conditions (default is an empty array, which requires MFA
	 * unconditionally)
	 * @since 7.1
	 */
	MultiFactorCondition[] when() default {};

}
