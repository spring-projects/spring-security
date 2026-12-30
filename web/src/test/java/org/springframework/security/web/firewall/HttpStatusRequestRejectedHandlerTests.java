/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.firewall;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.junit.jupiter.api.Test;

import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

public class HttpStatusRequestRejectedHandlerTests {

	@Test
	public void httpStatusRequestRejectedHandlerUsesStatus400byDefault() throws Exception {
		HttpStatusRequestRejectedHandler sut = new HttpStatusRequestRejectedHandler();
		HttpServletResponse response = mock(HttpServletResponse.class);
		sut.handle(mock(HttpServletRequest.class), response, mock(RequestRejectedException.class));
		verify(response).sendError(400);
	}

	@Test
	public void httpStatusRequestRejectedHandlerCanBeConfiguredToUseStatus() throws Exception {
		httpStatusRequestRejectedHandlerCanBeConfiguredToUseStatusHelper(400);
		httpStatusRequestRejectedHandlerCanBeConfiguredToUseStatusHelper(403);
		httpStatusRequestRejectedHandlerCanBeConfiguredToUseStatusHelper(500);
	}

	private void httpStatusRequestRejectedHandlerCanBeConfiguredToUseStatusHelper(int status) throws Exception {
		HttpStatusRequestRejectedHandler sut = new HttpStatusRequestRejectedHandler(status);
		HttpServletResponse response = mock(HttpServletResponse.class);
		sut.handle(mock(HttpServletRequest.class), response, mock(RequestRejectedException.class));
		verify(response).sendError(status);
	}

}
