/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.core.context;

import java.util.function.Supplier;

/**
 * An interface that allows delayed access to a {@link SecurityContext} that may be
 * generated.
 *
 * @author Steve Riesenberg
 * @since 5.8
 */
public interface DeferredSecurityContext extends Supplier<SecurityContext> {

	/**
	 * Returns true if {@link #get()} refers to a generated {@link SecurityContext} or
	 * false if it already existed.
	 * @return true if {@link #get()} refers to a generated {@link SecurityContext} or
	 * false if it already existed
	 */
	boolean isGenerated();

}
