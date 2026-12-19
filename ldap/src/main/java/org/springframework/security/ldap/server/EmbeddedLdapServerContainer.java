/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.ldap.server;

/**
 * Provides lifecycle services for an embedded LDAP server.
 *
 * @author Eleftheria Stein
 * @since 5.7
 */
public interface EmbeddedLdapServerContainer {

	/**
	 * Returns the embedded LDAP server port.
	 * @return the embedded LDAP server port
	 */
	int getPort();

	/**
	 * The embedded LDAP server port to connect to. Supplying 0 as the port indicates that
	 * a random available port should be selected.
	 * @param port the port to connect to
	 */
	void setPort(int port);

}
