/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

/**
 * Strategy interface and implementations for handling session-related behaviour for a
 * newly authenticated user.
 * <p>
 * Comes with support for:
 * <ul>
 * <li>Protection against session-fixation attacks</li>
 * <li>Controlling the number of sessions an authenticated user can have open</li>
 * </ul>
 */
@NullMarked
package org.springframework.security.web.authentication.session;

import org.jspecify.annotations.NullMarked;
