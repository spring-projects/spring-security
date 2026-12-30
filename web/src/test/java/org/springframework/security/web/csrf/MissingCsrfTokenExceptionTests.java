/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.csrf;

import org.junit.jupiter.api.Test;

/**
 * @author Rob Winch
 *
 */
public class MissingCsrfTokenExceptionTests {

	// CsrfChannelInterceptor requires this to work
	@Test
	public void nullExpectedTokenDoesNotFail() {
		new MissingCsrfTokenException(null);
	}

}
