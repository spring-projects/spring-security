/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.acls.domain;

import org.springframework.security.acls.model.Acl;

/**
 * Strategy used by {@link AclImpl} to determine whether a principal is permitted to call
 * administrative methods on the <code>AclImpl</code>.
 *
 * @author Ben Alex
 */
public interface AclAuthorizationStrategy {

	int CHANGE_OWNERSHIP = 0;

	int CHANGE_AUDITING = 1;

	int CHANGE_GENERAL = 2;

	void securityCheck(Acl acl, int changeType);

}
