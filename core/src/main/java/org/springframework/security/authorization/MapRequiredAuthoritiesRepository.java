/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.authorization;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import org.springframework.util.Assert;

/**
 * A {@link Map} based implementation of {@link RequiredAuthoritiesRepository}.
 *
 * @author Rob Winch
 * @since 7.0
 */
public final class MapRequiredAuthoritiesRepository implements RequiredAuthoritiesRepository {

	private final Map<String, List<String>> usernameToAuthorities = new ConcurrentHashMap<>();

	@Override
	public List<String> findRequiredAuthorities(String username) {
		Assert.hasText(username, "username cannot be empty");
		return this.usernameToAuthorities.getOrDefault(username, Collections.emptyList());
	}

	public void saveRequiredAuthorities(String username, List<String> authorities) {
		Assert.hasText(username, "username cannot be empty");
		Assert.notNull(authorities, "authorities cannot be null");
		List<String> userAuthorities = new ArrayList<>(authorities);
		this.usernameToAuthorities.put(username, userAuthorities);
	}

	public void deleteRequiredAuthorities(String username) {
		Assert.hasText(username, "username cannot be empty");
		this.usernameToAuthorities.remove(username);
	}

}
