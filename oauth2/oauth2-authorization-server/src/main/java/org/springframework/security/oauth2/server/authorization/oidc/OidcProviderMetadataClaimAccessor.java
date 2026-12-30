/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.server.authorization.oidc;

import java.net.URL;
import java.util.List;

import org.jspecify.annotations.Nullable;

import org.springframework.security.oauth2.core.ClaimAccessor;
import org.springframework.security.oauth2.core.oidc.OidcIdToken;
import org.springframework.security.oauth2.jose.jws.JwsAlgorithm;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationServerMetadataClaimAccessor;
import org.springframework.util.Assert;

/**
 * A {@link ClaimAccessor} for the "claims" that can be returned in the OpenID Provider
 * Configuration Response.
 *
 * @author Daniel Garnier-Moiroux
 * @author Joe Grandja
 * @since 7.0
 * @see ClaimAccessor
 * @see OAuth2AuthorizationServerMetadataClaimAccessor
 * @see OidcProviderMetadataClaimNames
 * @see OidcProviderConfiguration
 * @see <a target="_blank" href=
 * "https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderMetadata">3. OpenID
 * Provider Metadata</a>
 */
public interface OidcProviderMetadataClaimAccessor extends OAuth2AuthorizationServerMetadataClaimAccessor {

	/**
	 * Returns the Subject Identifier types supported {@code (subject_types_supported)}.
	 * @return the Subject Identifier types supported
	 */
	default List<String> getSubjectTypes() {
		List<String> subjectTypes = getClaimAsStringList(OidcProviderMetadataClaimNames.SUBJECT_TYPES_SUPPORTED);
		Assert.notNull(subjectTypes, "subjectTypes cannot be null");
		return subjectTypes;
	}

	/**
	 * Returns the {@link JwsAlgorithm JWS} signing algorithms supported for the
	 * {@link OidcIdToken ID Token} to encode the claims in a {@link Jwt}
	 * {@code (id_token_signing_alg_values_supported)}.
	 * @return the {@link JwsAlgorithm JWS} signing algorithms supported for the
	 * {@link OidcIdToken ID Token}
	 */
	default List<String> getIdTokenSigningAlgorithms() {
		List<String> idTokenSigningAlgorithms = getClaimAsStringList(
				OidcProviderMetadataClaimNames.ID_TOKEN_SIGNING_ALG_VALUES_SUPPORTED);
		Assert.notNull(idTokenSigningAlgorithms, "idTokenSigningAlgorithms cannot be null");
		return idTokenSigningAlgorithms;
	}

	/**
	 * Returns the {@code URL} of the OpenID Connect 1.0 UserInfo Endpoint
	 * {@code (userinfo_endpoint)}.
	 * @return the {@code URL} of the OpenID Connect 1.0 UserInfo Endpoint
	 */
	default @Nullable URL getUserInfoEndpoint() {
		return getClaimAsURL(OidcProviderMetadataClaimNames.USER_INFO_ENDPOINT);
	}

	/**
	 * Returns the {@code URL} of the OpenID Connect 1.0 End Session Endpoint
	 * {@code (end_session_endpoint)}.
	 * @return the {@code URL} of the OpenID Connect 1.0 End Session Endpoint
	 */
	default URL getEndSessionEndpoint() {
		URL endSessionEndpoint = getClaimAsURL(OidcProviderMetadataClaimNames.END_SESSION_ENDPOINT);
		Assert.notNull(endSessionEndpoint, "endSessionEndpoint cannot be null");
		return endSessionEndpoint;
	}

}
