/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.core.userdetails.cache;

import org.jspecify.annotations.Nullable;

import org.springframework.security.core.userdetails.UserCache;
import org.springframework.security.core.userdetails.UserDetails;

/**
 * Does not perform any caching.
 *
 * @author Ben Alex
 */
public class NullUserCache implements UserCache {

	@Override
	public @Nullable UserDetails getUserFromCache(String username) {
		return null;
	}

	@Override
	public void putUserInCache(UserDetails user) {
	}

	@Override
	public void removeUserFromCache(String username) {
	}

}
