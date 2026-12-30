/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.webauthn.api;

import java.io.Serial;
import java.util.Arrays;
import java.util.List;

/**
 * An immutable implementation of {@link AuthenticationExtensionsClientInputs}.
 *
 * @author Rob Winch
 * @since 6.4
 */
public class ImmutableAuthenticationExtensionsClientInputs implements AuthenticationExtensionsClientInputs {

	@Serial
	private static final long serialVersionUID = 4277817521578485720L;

	private final List<AuthenticationExtensionsClientInput> inputs;

	public ImmutableAuthenticationExtensionsClientInputs(List<AuthenticationExtensionsClientInput> inputs) {
		this.inputs = inputs;
	}

	public ImmutableAuthenticationExtensionsClientInputs(AuthenticationExtensionsClientInput... inputs) {
		this(Arrays.asList(inputs));
	}

	@Override
	public List<AuthenticationExtensionsClientInput> getInputs() {
		return this.inputs;
	}

}
