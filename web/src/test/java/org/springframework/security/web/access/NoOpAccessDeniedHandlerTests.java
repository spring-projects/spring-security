/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.access;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.junit.jupiter.api.Test;

import org.springframework.security.access.AccessDeniedException;

import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;

class NoOpAccessDeniedHandlerTests {

	private final NoOpAccessDeniedHandler handler = new NoOpAccessDeniedHandler();

	@Test
	void handleWhenInvokedThenDoesNothing() throws Exception {
		HttpServletRequest request = mock(HttpServletRequest.class);
		HttpServletResponse response = mock(HttpServletResponse.class);
		AccessDeniedException exception = mock(AccessDeniedException.class);
		this.handler.handle(request, response, exception);
		verifyNoInteractions(request, response, exception);
	}

}
