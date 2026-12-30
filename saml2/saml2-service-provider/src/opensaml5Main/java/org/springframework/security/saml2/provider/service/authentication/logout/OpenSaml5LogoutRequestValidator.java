/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.saml2.provider.service.authentication.logout;

import org.jspecify.annotations.NullMarked;

/**
 * An OpenSAML 5.x compatible implementation of {@link Saml2LogoutResponseValidator}
 *
 * @author Josh Cummings
 * @since 5.6
 */
@NullMarked
public final class OpenSaml5LogoutRequestValidator implements Saml2LogoutRequestValidator {

	@SuppressWarnings("deprecation")
	private final Saml2LogoutRequestValidator delegate = new BaseOpenSamlLogoutRequestValidator(
			new OpenSaml5Template());

	@Override
	public Saml2LogoutValidatorResult validate(Saml2LogoutRequestValidatorParameters parameters) {
		return this.delegate.validate(parameters);
	}

}
