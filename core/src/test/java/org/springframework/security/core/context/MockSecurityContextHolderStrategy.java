/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.core.context;

import java.util.function.Supplier;

public class MockSecurityContextHolderStrategy implements SecurityContextHolderStrategy {

	private Supplier<SecurityContext> context = () -> null;

	@Override
	public void clearContext() {
		this.context = () -> null;
	}

	@Override
	public SecurityContext getContext() {
		return this.context.get();
	}

	@Override
	public Supplier<SecurityContext> getDeferredContext() {
		return this.context;
	}

	@Override
	public void setContext(SecurityContext context) {
		this.context = () -> context;
	}

	@Override
	public void setDeferredContext(Supplier<SecurityContext> deferredContext) {
		this.context = deferredContext;
	}

	@Override
	public SecurityContext createEmptyContext() {
		return new SecurityContextImpl();
	}

}
