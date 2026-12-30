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

public class DefaultRequestRejectedHandlerTests {

	@Test
	public void defaultRequestRejectedHandlerRethrowsTheException() throws Exception {
		RequestRejectedException requestRejectedException = new RequestRejectedException("rejected");
		DefaultRequestRejectedHandler sut = new DefaultRequestRejectedHandler();
		assertThatExceptionOfType(RequestRejectedException.class)
			.isThrownBy(() -> sut.handle(mock(HttpServletRequest.class), mock(HttpServletResponse.class),
					requestRejectedException))
			.withMessage("rejected");
	}

}
