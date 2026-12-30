/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.authentication.ott;

import java.io.IOException;

import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.springframework.security.authentication.ott.OneTimeToken;

/**
 * Defines a strategy to handle generated one-time tokens.
 *
 * @author Marcus da Coregio
 * @since 6.4
 */
@FunctionalInterface
public interface OneTimeTokenGenerationSuccessHandler {

	/**
	 * Handles generated one-time tokens.
	 */
	void handle(HttpServletRequest request, HttpServletResponse response, OneTimeToken oneTimeToken)
			throws IOException, ServletException;

}
