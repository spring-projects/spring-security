/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.server.authorization.token;

import java.util.Collections;
import java.util.HashMap;
import java.util.Map;

import org.jspecify.annotations.Nullable;

import org.springframework.util.Assert;

/**
 * An {@link OAuth2TokenContext} implementation that provides access to the
 * {@link #getClaims() claims} of an OAuth 2.0 Token, allowing the ability to customize.
 *
 * @author Joe Grandja
 * @since 7.0
 * @see OAuth2TokenContext
 * @see OAuth2TokenClaimsSet.Builder
 */
public final class OAuth2TokenClaimsContext implements OAuth2TokenContext {

	private final Map<Object, Object> context;

	private OAuth2TokenClaimsContext(Map<Object, Object> context) {
		this.context = Collections.unmodifiableMap(new HashMap<>(context));
	}

	@SuppressWarnings("unchecked")
	@Override
	public <V> @Nullable V get(Object key) {
		return hasKey(key) ? (V) this.context.get(key) : null;
	}

	@Override
	public boolean hasKey(Object key) {
		Assert.notNull(key, "key cannot be null");
		return this.context.containsKey(key);
	}

	/**
	 * Returns the {@link OAuth2TokenClaimsSet.Builder claims} allowing the ability to
	 * add, replace, or remove.
	 * @return the {@link OAuth2TokenClaimsSet.Builder}
	 */
	public OAuth2TokenClaimsSet.Builder getClaims() {
		OAuth2TokenClaimsSet.Builder claimsBuilder = get(OAuth2TokenClaimsSet.Builder.class);
		Assert.notNull(claimsBuilder, "claimsBuilder cannot be null");
		return claimsBuilder;
	}

	/**
	 * Constructs a new {@link Builder} with the provided claims.
	 * @param claimsBuilder the claims to initialize the builder
	 * @return the {@link Builder}
	 */
	public static Builder with(OAuth2TokenClaimsSet.Builder claimsBuilder) {
		return new Builder(claimsBuilder);
	}

	/**
	 * A builder for {@link OAuth2TokenClaimsContext}.
	 */
	public static final class Builder extends AbstractBuilder<OAuth2TokenClaimsContext, Builder> {

		private Builder(OAuth2TokenClaimsSet.Builder claimsBuilder) {
			Assert.notNull(claimsBuilder, "claimsBuilder cannot be null");
			put(OAuth2TokenClaimsSet.Builder.class, claimsBuilder);
		}

		/**
		 * Builds a new {@link OAuth2TokenClaimsContext}.
		 * @return the {@link OAuth2TokenClaimsContext}
		 */
		@Override
		public OAuth2TokenClaimsContext build() {
			return new OAuth2TokenClaimsContext(getContext());
		}

	}

}
