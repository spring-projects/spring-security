/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.core.context;

import io.micrometer.context.ThreadLocalAccessor;
import reactor.core.publisher.Mono;

import org.springframework.util.Assert;

/**
 * A {@link ThreadLocalAccessor} for accessing a {@link SecurityContext} with the
 * {@link ReactiveSecurityContextHolder}.
 * <p>
 * This class adapts the {@link ReactiveSecurityContextHolder} to the
 * {@link ThreadLocalAccessor} contract to allow Micrometer Context Propagation to
 * automatically propagate a {@link SecurityContext} in Reactive applications. It is
 * automatically registered with the {@link io.micrometer.context.ContextRegistry} through
 * the {@link java.util.ServiceLoader} mechanism when context-propagation is on the
 * classpath.
 *
 * @author Steve Riesenberg
 * @since 6.5
 * @see io.micrometer.context.ContextRegistry
 */
public final class ReactiveSecurityContextHolderThreadLocalAccessor
		implements ThreadLocalAccessor<Mono<SecurityContext>> {

	private static final ThreadLocal<Mono<SecurityContext>> threadLocal = new ThreadLocal<>();

	@Override
	public Object key() {
		return SecurityContext.class;
	}

	@Override
	public Mono<SecurityContext> getValue() {
		return threadLocal.get();
	}

	@Override
	public void setValue(Mono<SecurityContext> securityContext) {
		Assert.notNull(securityContext, "securityContext cannot be null");
		threadLocal.set(securityContext);
	}

	@Override
	public void setValue() {
		threadLocal.remove();
	}

}
