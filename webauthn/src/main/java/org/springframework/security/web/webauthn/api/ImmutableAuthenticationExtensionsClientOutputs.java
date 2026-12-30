/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.webauthn.api;

import java.io.Serial;
import java.util.Arrays;
import java.util.List;

/**
 * An immutable implementation of {@link AuthenticationExtensionsClientOutputs}.
 *
 * @author Rob Winch
 */
public class ImmutableAuthenticationExtensionsClientOutputs implements AuthenticationExtensionsClientOutputs {

	@Serial
	private static final long serialVersionUID = -4656390173585180393L;

	private final List<AuthenticationExtensionsClientOutput<?>> outputs;

	public ImmutableAuthenticationExtensionsClientOutputs(List<AuthenticationExtensionsClientOutput<?>> outputs) {
		this.outputs = outputs;
	}

	public ImmutableAuthenticationExtensionsClientOutputs(AuthenticationExtensionsClientOutput<?>... outputs) {
		this(Arrays.asList(outputs));
	}

	@Override
	public List<AuthenticationExtensionsClientOutput<?>> getOutputs() {
		return this.outputs;
	}

}
