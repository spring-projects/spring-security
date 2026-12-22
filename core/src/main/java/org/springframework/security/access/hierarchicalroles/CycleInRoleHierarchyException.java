/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.access.hierarchicalroles;

/**
 * Exception that is thrown because of a cycle in the role hierarchy definition.
 *
 * @author Michael Mayr
 */
public class CycleInRoleHierarchyException extends RuntimeException {

	private static final long serialVersionUID = -4970510612118296707L;

	public CycleInRoleHierarchyException() {
		super("Exception thrown because of a cycle in the role hierarchy definition!");
	}

}
