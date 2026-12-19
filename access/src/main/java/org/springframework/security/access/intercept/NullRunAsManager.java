/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.access.intercept;

import java.util.Collection;

import org.jspecify.annotations.NullUnmarked;
import org.jspecify.annotations.Nullable;

import org.springframework.security.access.ConfigAttribute;
import org.springframework.security.core.Authentication;

/**
 * Implementation of a {@link RunAsManager} that does nothing.
 * <p>
 * This class should be used if you do not require run-as authentication replacement
 * functionality.
 *
 * @author Ben Alex
 * @deprecated please see {@link RunAsManager} deprecation notice
 */
@NullUnmarked
@Deprecated
final class NullRunAsManager implements RunAsManager {

	@Override
	public @Nullable Authentication buildRunAs(Authentication authentication, Object object,
			Collection<ConfigAttribute> config) {
		return null;
	}

	@Override
	public boolean supports(ConfigAttribute attribute) {
		return false;
	}

	@Override
	public boolean supports(Class<?> clazz) {
		return true;
	}

}
