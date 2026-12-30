/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

/**
 * Pre-authentication support for container-authenticated requests.
 * <p>
 * It is assumed that standard JEE security has been configured and Spring Security hooks
 * into the security methods exposed by {@code HttpServletRequest} to build
 * {@code Authentication} object for the user.
 */
@NullMarked
package org.springframework.security.web.authentication.preauth.j2ee;

import org.jspecify.annotations.NullMarked;
