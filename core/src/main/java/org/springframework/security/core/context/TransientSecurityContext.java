/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.core.context;

import java.io.Serial;

import org.springframework.security.core.Authentication;
import org.springframework.security.core.Transient;

/**
 * A {@link SecurityContext} that is annotated with @{@link Transient} and thus should
 * never be stored across requests. This is useful in situations where one might run as a
 * different user for part of a request.
 *
 * @author Rob Winch
 * @since 5.7
 */
@Transient
public class TransientSecurityContext extends SecurityContextImpl {

	@Serial
	private static final long serialVersionUID = -7925492364422193347L;

	public TransientSecurityContext() {
	}

	public TransientSecurityContext(Authentication authentication) {
		super(authentication);
	}

}
