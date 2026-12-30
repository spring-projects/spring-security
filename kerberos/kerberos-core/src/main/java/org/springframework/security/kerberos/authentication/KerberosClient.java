/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.kerberos.authentication;

/**
 * Logs in a user against a Kerberos server.
 *
 * @author Mike Wiesner
 * @author Bogdan Mustiata
 * @since 1.0
 * @version $Id$
 */
public interface KerberosClient {

	JaasSubjectHolder login(String username, String password);

}
