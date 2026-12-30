/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.server.csrf;

import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;

/**
 * Utility class for holding the logger for {@link ServerCsrfTokenRequestHandler}.
 */
final class ServerCsrfTokenRequestHandlerLoggerHolder {

	static final Log logger = LogFactory.getLog(ServerCsrfTokenRequestHandler.class);

	private ServerCsrfTokenRequestHandlerLoggerHolder() {
	}

}
