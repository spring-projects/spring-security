/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.config.annotation.web.socket;

import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.security.web.csrf.DeferredCsrfToken;

/**
 * @author Steve Riesenberg
 */
final class TestDeferredCsrfToken implements DeferredCsrfToken {

	private final CsrfToken csrfToken;

	TestDeferredCsrfToken(CsrfToken csrfToken) {
		this.csrfToken = csrfToken;
	}

	@Override
	public CsrfToken get() {
		return this.csrfToken;
	}

	@Override
	public boolean isGenerated() {
		return false;
	}

}
