/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.ldap.ppolicy;

/**
 * Provides access to LDAP password policy data for a user.
 *
 * @author Luke Taylor
 * @since 3.0
 */
public interface PasswordPolicyData {

	int getTimeBeforeExpiration();

	int getGraceLoginsRemaining();

}
