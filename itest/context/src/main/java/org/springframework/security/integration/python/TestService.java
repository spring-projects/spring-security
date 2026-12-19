/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.integration.python;

import org.springframework.security.access.prepost.PreAuthorize;

public interface TestService {

	@PreAuthorize("someMethod.py")
	void someMethod();

}
