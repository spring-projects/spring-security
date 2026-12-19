/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.integration.python;

public class TestServiceImpl implements TestService {

	@Override
	public void someMethod() {
		System.out.print("Invoked someMethod()");
	}

}
