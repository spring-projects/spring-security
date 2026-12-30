/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.acls;

import java.util.UUID;

/**
 * Dummy domain object class with a {@link UUID} for the Id.
 *
 * @author Luke Taylor
 */
public final class TargetObjectWithUUID {

	private UUID id;

	public UUID getId() {
		return this.id;
	}

	public void setId(UUID id) {
		this.id = id;
	}

}
