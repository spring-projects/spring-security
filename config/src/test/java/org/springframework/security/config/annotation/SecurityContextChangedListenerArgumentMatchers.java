/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.config.annotation;

import org.mockito.ArgumentMatcher;

import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextChangedEvent;

import static org.mockito.ArgumentMatchers.argThat;

public final class SecurityContextChangedListenerArgumentMatchers {

	public static SecurityContextChangedEvent setAuthentication(Class<? extends Authentication> authenticationClass) {
		return argThat(new ArgumentMatcher<SecurityContextChangedEvent>() {
			public boolean matches(SecurityContextChangedEvent event) {
				Authentication previous = authentication(event.getOldContext());
				Authentication next = authentication(event.getNewContext());
				return previous == null && next != null && authenticationClass.isAssignableFrom(next.getClass());
			}

			public String toString() {
				return "authentication set to " + authenticationClass;
			}
		});
	}

	private static Authentication authentication(SecurityContext context) {
		if (context == null) {
			return null;
		}
		return context.getAuthentication();
	}

	private SecurityContextChangedListenerArgumentMatchers() {

	}

}
