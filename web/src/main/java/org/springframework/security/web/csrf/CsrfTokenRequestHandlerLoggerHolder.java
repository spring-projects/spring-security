/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.csrf;

import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;

/**
 * Utility class for holding the logger for {@link CsrfTokenRequestHandler}.
 */
final class CsrfTokenRequestHandlerLoggerHolder {

	static final Log logger = LogFactory.getLog(CsrfTokenRequestHandler.class);

	private CsrfTokenRequestHandlerLoggerHolder() {
	}

}
