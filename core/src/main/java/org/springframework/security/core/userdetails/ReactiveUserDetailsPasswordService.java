/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.core.userdetails;

import org.jspecify.annotations.Nullable;
import reactor.core.publisher.Mono;

/**
 * An API for changing a {@link UserDetails} password.
 *
 * @author Rob Winch
 * @since 5.1
 */
public interface ReactiveUserDetailsPasswordService {

	ReactiveUserDetailsPasswordService NOOP = (user, newPassword) -> Mono.just(user);

	/**
	 * Modify the specified user's password. This should change the user's password in the
	 * persistent user repository (database, LDAP etc).
	 * @param user the user to modify the password for
	 * @param newPassword the password to change to
	 * @return the updated UserDetails with the new password
	 */
	Mono<UserDetails> updatePassword(UserDetails user, @Nullable String newPassword);

}
