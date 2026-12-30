/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.authentication.preauth.websphere;

import java.util.List;

import org.jspecify.annotations.Nullable;

/**
 * Provides indirection between classes using websphere and the actual container
 * interaction, allowing for easier unit testing.
 * <p>
 * Only for internal use.
 *
 * @author Luke Taylor
 * @since 3.0.0
 */
interface WASUsernameAndGroupsExtractor {

	List<String> getGroupsForCurrentUser();

	@Nullable String getCurrentUserName();

}
