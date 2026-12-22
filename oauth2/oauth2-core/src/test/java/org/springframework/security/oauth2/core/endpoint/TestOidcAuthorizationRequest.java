/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.core.endpoint;

import java.util.Map;

import org.springframework.security.oauth2.core.oidc.endpoint.OidcParameterNames;

/**
 * @author Joe Grandja
 */
@SuppressWarnings("serial")
public class TestOidcAuthorizationRequest extends OAuth2AuthorizationRequest {

	private final String nonce;

	protected TestOidcAuthorizationRequest(Builder builder) {
		super(builder);
		this.nonce = builder.nonce;
	}

	public String getNonce() {
		return this.nonce;
	}

	public static Builder builder() {
		return new Builder();
	}

	public static class Builder extends AbstractBuilder<TestOidcAuthorizationRequest, Builder> {

		private String nonce;

		public Builder nonce(String nonce) {
			this.nonce = nonce;
			return this;
		}

		@Override
		public TestOidcAuthorizationRequest build() {
			return new TestOidcAuthorizationRequest(this);
		}

		@Override
		protected Map<String, Object> getParameters() {
			Map<String, Object> parameters = super.getParameters();
			if (this.nonce != null) {
				parameters.put(OidcParameterNames.NONCE, this.nonce);
			}
			return parameters;
		}

	}

}
