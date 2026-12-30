/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.authentication;

import java.util.function.Consumer;

import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.core.userdetails.PasswordEncodedUser;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;

/**
 * @author Rob Winch
 * @author Evgeniy Cheban
 * @since 5.0
 */
public class TestAuthentication extends PasswordEncodedUser {

	private static final Authentication ANONYMOUS = new AnonymousAuthenticationToken("key", "anonymous",
			AuthorityUtils.createAuthorityList("ROLE_ANONYMOUS"));

	private static final RememberMeAuthenticationToken REMEMBER_ME = new RememberMeAuthenticationToken("key", "user",
			AuthorityUtils.createAuthorityList("ROLE_USER"));

	public static Authentication authenticatedAdmin() {
		return authenticated(admin());
	}

	public static Authentication authenticatedUser() {
		return authenticated(user());
	}

	public static Authentication authenticatedUser(Consumer<User.UserBuilder> consumer) {
		User.UserBuilder builder = withUsername("user");
		consumer.accept(builder);
		return authenticated(builder.build());
	}

	public static Authentication authenticated(UserDetails user) {
		return UsernamePasswordAuthenticationToken.authenticated(user, null, user.getAuthorities());
	}

	public static Authentication anonymousUser() {
		return ANONYMOUS;
	}

	public static Authentication rememberMeUser() {
		return REMEMBER_ME;
	}

}
