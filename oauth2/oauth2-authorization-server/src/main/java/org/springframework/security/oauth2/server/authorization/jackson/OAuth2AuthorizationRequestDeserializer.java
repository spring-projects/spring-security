/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.server.authorization.jackson;

import java.util.Collections;
import java.util.Map;

import org.jspecify.annotations.Nullable;
import tools.jackson.core.JsonParser;
import tools.jackson.databind.DeserializationContext;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ValueDeserializer;
import tools.jackson.databind.exc.InvalidFormatException;

import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest.Builder;
import org.springframework.util.Assert;

/**
 * A {@code JsonDeserializer} for {@link OAuth2AuthorizationRequest}.
 *
 * @author Joe Grandja
 * @since 7.0
 * @see OAuth2AuthorizationRequest
 * @see OAuth2AuthorizationRequestMixin
 */
final class OAuth2AuthorizationRequestDeserializer extends ValueDeserializer<OAuth2AuthorizationRequest> {

	@Override
	public OAuth2AuthorizationRequest deserialize(JsonParser parser, DeserializationContext context) {
		JsonNode root = context.readTree(parser);
		return deserialize(parser, context, root);
	}

	private OAuth2AuthorizationRequest deserialize(JsonParser parser, DeserializationContext context, JsonNode root) {
		AuthorizationGrantType authorizationGrantType = convertAuthorizationGrantType(
				JsonNodeUtils.findObjectNode(root, "authorizationGrantType"));
		Assert.notNull(authorizationGrantType, "authorizationGrantType cannot be null");
		Builder builder = getBuilder(parser, authorizationGrantType);
		String authorizationUri = JsonNodeUtils.findStringValue(root, "authorizationUri");
		Assert.notNull(authorizationUri, "authorizationUri cannot be null");
		builder.authorizationUri(authorizationUri);
		String clientId = JsonNodeUtils.findStringValue(root, "clientId");
		Assert.notNull(clientId, "clientId cannot be null");
		builder.clientId(clientId);
		builder.redirectUri(JsonNodeUtils.findStringValue(root, "redirectUri"));
		builder.scopes(JsonNodeUtils.findValue(root, "scopes", JsonNodeUtils.STRING_SET, context));
		builder.state(JsonNodeUtils.findStringValue(root, "state"));
		Map<String, Object> additionalParameters = JsonNodeUtils.findValue(root, "additionalParameters",
				JsonNodeUtils.STRING_OBJECT_MAP, context);
		builder.additionalParameters((additionalParameters != null) ? additionalParameters : Collections.emptyMap());
		String authorizationRequestUri = JsonNodeUtils.findStringValue(root, "authorizationRequestUri");
		if (authorizationRequestUri != null) {
			builder.authorizationRequestUri(authorizationRequestUri);
		}
		Map<String, Object> attributes = JsonNodeUtils.findValue(root, "attributes", JsonNodeUtils.STRING_OBJECT_MAP,
				context);
		builder.attributes((attributes != null) ? attributes : Collections.emptyMap());
		return builder.build();
	}

	private Builder getBuilder(JsonParser parser, AuthorizationGrantType authorizationGrantType) {
		if (AuthorizationGrantType.AUTHORIZATION_CODE.equals(authorizationGrantType)) {
			return OAuth2AuthorizationRequest.authorizationCode();
		}
		throw new InvalidFormatException(parser, "Invalid authorizationGrantType", authorizationGrantType,
				AuthorizationGrantType.class);
	}

	private static @Nullable AuthorizationGrantType convertAuthorizationGrantType(@Nullable JsonNode jsonNode) {
		if (jsonNode == null) {
			return null;
		}
		String value = JsonNodeUtils.findStringValue(jsonNode, "value");
		if (AuthorizationGrantType.AUTHORIZATION_CODE.getValue().equalsIgnoreCase(value)) {
			return AuthorizationGrantType.AUTHORIZATION_CODE;
		}
		return null;
	}

}
