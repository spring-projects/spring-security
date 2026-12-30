/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.csrf;

final class TestDeferredCsrfToken implements DeferredCsrfToken {

	private final CsrfToken csrfToken;

	private final boolean isGenerated;

	TestDeferredCsrfToken(CsrfToken csrfToken, boolean isGenerated) {
		this.csrfToken = csrfToken;
		this.isGenerated = isGenerated;
	}

	@Override
	public CsrfToken get() {
		return this.csrfToken;
	}

	@Override
	public boolean isGenerated() {
		return this.isGenerated;
	}

}
