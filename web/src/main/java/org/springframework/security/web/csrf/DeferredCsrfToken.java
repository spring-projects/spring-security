/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.csrf;

import java.util.function.Supplier;

/**
 * An interface that allows delayed access to a {@link CsrfToken} that may be generated.
 *
 * @author Rob Winch
 * @author Steve Riesenberg
 * @author Daeho Kwon
 * @since 5.8
 */
public interface DeferredCsrfToken extends Supplier<CsrfToken> {

	/**
	 * Gets the {@link CsrfToken}.
	 * @return a non-null {@link CsrfToken}
	 */
	CsrfToken get();

	/**
	 * Returns true if {@link #get()} refers to a generated {@link CsrfToken} or false if
	 * it already existed.
	 * @return true if {@link #get()} refers to a generated {@link CsrfToken} or false if
	 * it already existed.
	 */
	boolean isGenerated();

}
