/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.acls.model;

/**
 * A mutable ACL that provides audit capabilities.
 *
 * @author Ben Alex
 */
public interface AuditableAcl extends MutableAcl {

	void updateAuditing(int aceIndex, boolean auditSuccess, boolean auditFailure);

}
