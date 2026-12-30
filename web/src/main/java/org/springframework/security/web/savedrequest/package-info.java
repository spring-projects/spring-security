/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

/**
 * Classes related to the caching of an {@code HttpServletRequest} which requires
 * authentication. While the user is logging in, the request is cached (using the
 * RequestCache implementation) by the ExceptionTranslationFilter. Once the user has been
 * authenticated, the original request is restored following a redirect to a matching URL,
 * and the {@code RequestCache} is queried to obtain the original (matching) request.
 */
@NullMarked
package org.springframework.security.web.savedrequest;

import org.jspecify.annotations.NullMarked;
