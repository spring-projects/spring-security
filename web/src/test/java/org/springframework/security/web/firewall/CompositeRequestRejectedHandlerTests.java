/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.firewall;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.mockito.Mockito.mock;

public class CompositeRequestRejectedHandlerTests {

	@Test
	void compositeRequestRejectedHandlerRethrowsTheException() {
		RequestRejectedException requestRejectedException = new RequestRejectedException("rejected");
		CompositeRequestRejectedHandler handler = new CompositeRequestRejectedHandler(
				new DefaultRequestRejectedHandler());
		assertThatExceptionOfType(RequestRejectedException.class)
			.isThrownBy(() -> handler.handle(mock(HttpServletRequest.class), mock(HttpServletResponse.class),
					requestRejectedException))
			.withMessage("rejected");
	}

	@Test
	void compositeRequestRejectedHandlerForbidsEmptyHandlers() {
		assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(CompositeRequestRejectedHandler::new);
	}

}
