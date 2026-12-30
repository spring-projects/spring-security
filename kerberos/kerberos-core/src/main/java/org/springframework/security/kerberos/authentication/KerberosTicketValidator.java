/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.kerberos.authentication;

import org.springframework.security.authentication.BadCredentialsException;

/**
 * Implementations of this interface are used in
 * {@link KerberosServiceAuthenticationProvider} to validate a Kerberos/SPNEGO Ticket.
 *
 * @author Mike Wiesner
 * @author Jeremy Stone
 * @since 1.0
 * @see KerberosServiceAuthenticationProvider
 */
public interface KerberosTicketValidator {

	/**
	 * Validates a Kerberos/SPNEGO ticket.
	 * @param token Kerberos/SPNEGO ticket
	 * @return authenticated kerberos principal
	 * @throws BadCredentialsException if the ticket is not valid
	 */
	KerberosTicketValidation validateTicket(byte[] token) throws BadCredentialsException;

}
