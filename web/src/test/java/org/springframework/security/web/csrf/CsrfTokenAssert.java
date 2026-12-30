/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.csrf;

import org.assertj.core.api.AbstractAssert;
import org.assertj.core.api.Assertions;

/**
 * Assertion for validating the properties on CsrfToken are the same.
 */
public class CsrfTokenAssert extends AbstractAssert<CsrfTokenAssert, CsrfToken> {

	protected CsrfTokenAssert(CsrfToken csrfToken) {
		super(csrfToken, CsrfTokenAssert.class);
	}

	public static CsrfTokenAssert assertThatCsrfToken(Object csrfToken) {
		return new CsrfTokenAssert((CsrfToken) csrfToken);
	}

	public static CsrfTokenAssert assertThat(CsrfToken csrfToken) {
		return new CsrfTokenAssert(csrfToken);
	}

	public CsrfTokenAssert isEqualTo(CsrfToken csrfToken) {
		isNotNull();
		assertThat(csrfToken).isNotNull();
		Assertions.assertThat(this.actual.getHeaderName()).isEqualTo(csrfToken.getHeaderName());
		Assertions.assertThat(this.actual.getParameterName()).isEqualTo(csrfToken.getParameterName());
		Assertions.assertThat(this.actual.getToken()).isEqualTo(csrfToken.getToken());
		return this;
	}

}
