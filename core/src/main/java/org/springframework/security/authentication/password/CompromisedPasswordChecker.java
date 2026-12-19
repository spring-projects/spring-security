/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.authentication.password;

import org.jspecify.annotations.Nullable;

/**
 * An API for checking if a password has been compromised.
 *
 * @author Marcus da Coregio
 * @since 6.3
 */
public interface CompromisedPasswordChecker {

	/**
	 * Check whether the password is compromised. If password is null, then the return
	 * value must be false for {@link CompromisedPasswordDecision#isCompromised()} since a
	 * null password represents no password (e.g. the user leverages Passkeys instead).
	 * @param password the password to check
	 * @return a non-null {@link CompromisedPasswordDecision}
	 */
	CompromisedPasswordDecision check(@Nullable String password);

}
