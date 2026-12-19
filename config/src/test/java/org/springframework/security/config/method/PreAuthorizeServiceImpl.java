/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.config.method;

/**
 * @author Rob Winch
 *
 */
public class PreAuthorizeServiceImpl {

	@PreAuthorizeAdminRole
	public void preAuthorizeAdminRole() {
	}

	@ContactPermission
	public void contactPermission(Contact contact) {
	}

}
