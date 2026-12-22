/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.acls.model;

import java.io.Serializable;

import org.jspecify.annotations.Nullable;

/**
 * Represents an individual permission assignment within an {@link Acl}.
 *
 * <p>
 * Instances MUST be immutable, as they are returned by <code>Acl</code> and should not
 * allow client modification.
 * </p>
 *
 * @author Ben Alex
 */
public interface AccessControlEntry extends Serializable {

	Acl getAcl();

	/**
	 * Obtains an identifier that represents this ACE.
	 * @return the identifier, or <code>null</code> if unsaved
	 */
	@Nullable Serializable getId();

	Permission getPermission();

	Sid getSid();

	/**
	 * Indicates the permission is being granted to the relevant Sid. If false, indicates
	 * the permission is being revoked/blocked.
	 * @return true if being granted, false otherwise
	 */
	boolean isGranting();

}
