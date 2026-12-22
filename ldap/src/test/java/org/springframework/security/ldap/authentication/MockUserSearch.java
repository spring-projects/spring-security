/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.ldap.authentication;

import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;

import org.springframework.ldap.core.DirContextOperations;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.ldap.search.LdapUserSearch;

/**
 * @author Luke Taylor
 */
@NullMarked
public class MockUserSearch implements LdapUserSearch {

	@Nullable DirContextOperations user;

	public MockUserSearch() {
	}

	public MockUserSearch(DirContextOperations user) {
		this.user = user;
	}

	@Override
	public DirContextOperations searchForUser(String username) {
		if (this.user == null) {
			throw UsernameNotFoundException.fromUsername(username);
		}
		return this.user;
	}

}
