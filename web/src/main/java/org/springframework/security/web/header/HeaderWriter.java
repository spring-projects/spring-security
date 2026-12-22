/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.header;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

/**
 * Contract for writing headers to a {@link HttpServletResponse}.
 *
 * @author Marten Deinum
 * @author Rob Winch
 * @since 3.2
 * @see HeaderWriterFilter
 */
public interface HeaderWriter {

	/**
	 * Create a {@code Header} instance.
	 * @param request the request
	 * @param response the response
	 */
	void writeHeaders(HttpServletRequest request, HttpServletResponse response);

}
