/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.integration.python;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.test.context.ContextConfiguration;
import org.springframework.test.context.junit.jupiter.SpringExtension;

@ContextConfiguration(locations = { "/python-method-access-app-context.xml" })
@ExtendWith(SpringExtension.class)
public class PythonInterpreterBasedSecurityTests {

	@Autowired
	private TestService service;

	@Test
	public void serviceMethod() {
		SecurityContextHolder.getContext()
			.setAuthentication(UsernamePasswordAuthenticationToken.unauthenticated("bob", "bobspassword"));

		// for (int i=0; i < 1000; i++) {
		this.service.someMethod();
		// }
	}

}
