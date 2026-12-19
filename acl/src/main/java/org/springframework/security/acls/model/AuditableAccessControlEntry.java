/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.acls.model;

/**
 * Represents an ACE that provides auditing information.
 *
 * @author Ben Alex
 */
public interface AuditableAccessControlEntry extends AccessControlEntry {

	boolean isAuditFailure();

	boolean isAuditSuccess();

}
