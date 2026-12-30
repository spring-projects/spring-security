/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.session;

import java.io.IOException;

import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

/**
 * Determines the behaviour of the {@code SessionManagementFilter} when an invalid session
 * Id is submitted and detected in the {@code SessionManagementFilter}.
 *
 * @author Luke Taylor
 */
public interface InvalidSessionStrategy {

	void onInvalidSessionDetected(HttpServletRequest request, HttpServletResponse response)
			throws IOException, ServletException;

}
