/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web;

import java.util.Locale;

import jakarta.servlet.ServletRequest;
import org.jspecify.annotations.Nullable;

/**
 * <code>PortMapper</code> implementations provide callers with information about which
 * HTTP ports are associated with which HTTPS ports on the system, and vice versa.
 *
 * @author Ben Alex
 */
public interface PortMapper {

	/**
	 * Locates the HTTP port associated with the specified HTTPS port.
	 * <P>
	 * Returns <code>null</code> if unknown.
	 * </p>
	 * @param httpsPort
	 * @return the HTTP port or <code>null</code> if unknown
	 */
	@Nullable Integer lookupHttpPort(Integer httpsPort);

	/**
	 * Locates the HTTPS port associated with the specified HTTP port.
	 * <P>
	 * Returns <code>null</code> if unknown.
	 * </p>
	 * @param httpPort
	 * @return the HTTPS port or <code>null</code> if unknown
	 */
	@Nullable Integer lookupHttpsPort(Integer httpPort);

	/**
	 * Get server port from request and automatically apply the configured mapping.
	 * @param request ServletRequest
	 * @return the mapped port
	 */
	default Integer getServerPort(ServletRequest request) {
		int serverPort = request.getServerPort();
		String scheme = request.getScheme().toLowerCase(Locale.ENGLISH);
		Integer mappedPort = null;
		if ("http".equals(scheme)) {
			mappedPort = lookupHttpPort(serverPort);
		}
		else if ("https".equals(scheme)) {
			mappedPort = lookupHttpsPort(serverPort);
		}
		return (mappedPort != null) ? mappedPort : serverPort;
	}

}
