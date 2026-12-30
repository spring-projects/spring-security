/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.server.authorization.context;

import java.util.function.Supplier;

import org.jspecify.annotations.Nullable;

import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;

/**
 * @author Joe Grandja
 */
public class TestAuthorizationServerContext implements AuthorizationServerContext {

	private final AuthorizationServerSettings authorizationServerSettings;

	private final Supplier<String> issuerSupplier;

	public TestAuthorizationServerContext(AuthorizationServerSettings authorizationServerSettings,
			@Nullable Supplier<String> issuerSupplier) {
		this.authorizationServerSettings = authorizationServerSettings;
		this.issuerSupplier = issuerSupplier;
	}

	@Override
	public String getIssuer() {
		return (this.issuerSupplier != null) ? this.issuerSupplier.get() : getAuthorizationServerSettings().getIssuer();
	}

	@Override
	public AuthorizationServerSettings getAuthorizationServerSettings() {
		return this.authorizationServerSettings;
	}

}
