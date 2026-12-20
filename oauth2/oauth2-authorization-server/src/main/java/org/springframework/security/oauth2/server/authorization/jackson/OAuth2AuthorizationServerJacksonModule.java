/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.server.authorization.jackson;

import java.net.URL;

import tools.jackson.core.Version;
import tools.jackson.databind.jsontype.BasicPolymorphicTypeValidator;

import org.springframework.security.jackson.SecurityJacksonModule;
import org.springframework.security.jackson.SecurityJacksonModules;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2TokenExchangeActor;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2TokenExchangeCompositeAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.jackson2.OAuth2AuthorizationTokenMixin;
import org.springframework.security.oauth2.server.authorization.settings.OAuth2TokenFormat;

/**
 * Jackson {@code Module} for {@code spring-security-oauth2-authorization-server}, that
 * registers the following mix-in annotations:
 *
 * <ul>
 * <li>{@link OAuth2TokenExchangeActorMixin}</li>
 * <li>{@link OAuth2AuthorizationRequestMixin}</li>
 * <li>{@link OAuth2TokenExchangeCompositeAuthenticationTokenMixin}</li>
 * <li>{@link JwsAlgorithmMixin}</li>
 * <li>{@link OAuth2TokenFormatMixin}</li>
 * </ul>
 *
 * <p>
 * The recommended way to configure it is to use {@link SecurityJacksonModules} in order
 * to enable properly automatic inclusion of type information with related validation.
 *
 * <pre>
 *     ClassLoader loader = getClass().getClassLoader();
 *     JsonMapper mapper = JsonMapper.builder()
 * 				.addModules(SecurityJacksonModules.getModules(loader))
 * 				.build();
 * </pre>
 *
 * @author Sebastien Deleuze
 * @author Steve Riesenberg
 * @since 7.0
 */
@SuppressWarnings("serial")
public class OAuth2AuthorizationServerJacksonModule extends SecurityJacksonModule {

	public OAuth2AuthorizationServerJacksonModule() {
		super(OAuth2AuthorizationServerJacksonModule.class.getName(), new Version(1, 0, 0, null, null, null));
	}

	@Override
	public void configurePolymorphicTypeValidator(BasicPolymorphicTypeValidator.Builder builder) {
		builder.allowIfSubType(OAuth2TokenFormat.class)
			.allowIfSubType(OAuth2TokenExchangeActor.class)
			.allowIfSubType(OAuth2TokenExchangeCompositeAuthenticationToken.class)
			.allowIfSubType(SignatureAlgorithm.class)
			.allowIfSubType(MacAlgorithm.class)
			.allowIfSubType(OAuth2AuthorizationRequest.class)
			.allowIfSubType(URL.class);
	}

	@Override
	public void setupModule(SetupContext context) {
		context.setMixIn(OAuth2TokenExchangeActor.class, OAuth2TokenExchangeActorMixin.class);
		context.setMixIn(OAuth2AuthorizationRequest.class, OAuth2AuthorizationRequestMixin.class);
		context.setMixIn(OAuth2TokenExchangeCompositeAuthenticationToken.class,
				OAuth2TokenExchangeCompositeAuthenticationTokenMixin.class);
		context.setMixIn(SignatureAlgorithm.class, JwsAlgorithmMixin.class);
		context.setMixIn(MacAlgorithm.class, JwsAlgorithmMixin.class);
		context.setMixIn(OAuth2TokenFormat.class, OAuth2TokenFormatMixin.class);
		context.setMixIn(OAuth2Authorization.Token.class, OAuth2AuthorizationTokenMixin.class);
	}

}
