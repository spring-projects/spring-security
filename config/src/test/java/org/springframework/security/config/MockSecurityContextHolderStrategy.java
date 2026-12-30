/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.config;

import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolderStrategy;
import org.springframework.security.core.context.SecurityContextImpl;

public class MockSecurityContextHolderStrategy implements SecurityContextHolderStrategy {

	private SecurityContext context;

	@Override
	public synchronized void clearContext() {
		this.context = null;
	}

	@Override
	public synchronized SecurityContext getContext() {
		if (this.context == null) {
			this.context = createEmptyContext();
		}
		return this.context;
	}

	@Override
	public synchronized void setContext(SecurityContext context) {
		this.context = context;
	}

	@Override
	public SecurityContext createEmptyContext() {
		return new SecurityContextImpl();
	}

}
