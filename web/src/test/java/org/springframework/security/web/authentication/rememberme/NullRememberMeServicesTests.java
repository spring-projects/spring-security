/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.authentication.rememberme;

import org.junit.jupiter.api.Test;

import org.springframework.security.web.authentication.NullRememberMeServices;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests {@link org.springframework.security.web.authentication.NullRememberMeServices}.
 *
 * @author Ben Alex
 */
public class NullRememberMeServicesTests {

	@Test
	public void testAlwaysReturnsNull() {
		NullRememberMeServices services = new NullRememberMeServices();
		assertThat(services.autoLogin(null, null)).isNull();
		services.loginFail(null, null);
		services.loginSuccess(null, null, null);
	}

}
