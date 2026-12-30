/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.test.context;

import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.context.SecurityContextHolderStrategy;

public final class TestSecurityContextHolderStrategyAdapter implements SecurityContextHolderStrategy {

	@Override
	public void clearContext() {
		TestSecurityContextHolder.clearContext();
	}

	@Override
	public SecurityContext getContext() {
		return TestSecurityContextHolder.getContext();
	}

	@Override
	public void setContext(SecurityContext context) {
		TestSecurityContextHolder.setContext(context);
	}

	@Override
	public SecurityContext createEmptyContext() {
		return SecurityContextHolder.createEmptyContext();
	}

}
