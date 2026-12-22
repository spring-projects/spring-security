/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.core.context;

/**
 * A listener for {@link SecurityContextChangedEvent}s.
 *
 * @author Josh Cummings
 * @since 5.6
 */
@FunctionalInterface
public interface SecurityContextChangedListener {

	void securityContextChanged(SecurityContextChangedEvent event);

}
