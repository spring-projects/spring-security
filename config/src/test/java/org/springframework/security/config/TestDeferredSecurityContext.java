/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.config;

import org.springframework.security.core.context.DeferredSecurityContext;
import org.springframework.security.core.context.SecurityContext;

/**
 * @author Steve Riesenberg
 */
public class TestDeferredSecurityContext implements DeferredSecurityContext {

	private SecurityContext securityContext;

	private boolean isGenerated;

	public TestDeferredSecurityContext(SecurityContext securityContext, boolean isGenerated) {
		this.securityContext = securityContext;
		this.isGenerated = isGenerated;
	}

	@Override
	public SecurityContext get() {
		return this.securityContext;
	}

	@Override
	public boolean isGenerated() {
		return this.isGenerated;
	}

}
