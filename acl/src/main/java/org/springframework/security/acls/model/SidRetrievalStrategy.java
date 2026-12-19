/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.acls.model;

import java.util.List;

import org.springframework.security.core.Authentication;

/**
 * Strategy interface that provides an ability to determine the {@link Sid} instances
 * applicable for an {@link Authentication}.
 *
 * @author Ben Alex
 */
public interface SidRetrievalStrategy {

	List<Sid> getSids(Authentication authentication);

}
