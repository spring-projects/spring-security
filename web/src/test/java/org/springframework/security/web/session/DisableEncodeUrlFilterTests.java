/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.session;

import java.util.function.Consumer;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import static org.mockito.Mockito.verifyNoInteractions;

/**
 * @author Rob Winch
 */
@ExtendWith(MockitoExtension.class)
class DisableEncodeUrlFilterTests {

	@Mock
	private HttpServletRequest request;

	@Mock
	private HttpServletResponse response;

	private DisableEncodeUrlFilter filter = new DisableEncodeUrlFilter();

	@Test
	void doFilterDisablesEncodeURL() throws Exception {
		verifyDoFilterDoesNotInteractWithResponse((httpResponse) -> httpResponse.encodeURL("/"));
	}

	@Test
	void doFilterDisablesEncodeRedirectURL() throws Exception {
		verifyDoFilterDoesNotInteractWithResponse((httpResponse) -> httpResponse.encodeRedirectURL("/"));
	}

	private void verifyDoFilterDoesNotInteractWithResponse(Consumer<HttpServletResponse> toInvoke) throws Exception {
		this.filter.doFilter(this.request, this.response, (request, response) -> {
			HttpServletResponse httpResponse = (HttpServletResponse) response;
			toInvoke.accept(httpResponse);
		});
		verifyNoInteractions(this.response);
	}

}
