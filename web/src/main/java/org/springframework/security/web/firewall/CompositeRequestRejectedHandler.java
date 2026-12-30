/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.firewall;

import java.io.IOException;
import java.util.Arrays;
import java.util.List;

import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.springframework.util.Assert;

/**
 * A {@link RequestRejectedHandler} that delegates to several other
 * {@link RequestRejectedHandler}s.
 *
 * @author Adam Ostrožlík
 * @since 5.7
 */
public final class CompositeRequestRejectedHandler implements RequestRejectedHandler {

	private final List<RequestRejectedHandler> requestRejectedhandlers;

	/**
	 * Creates a new instance.
	 * @param requestRejectedhandlers the {@link RequestRejectedHandler} instances to
	 * handle {@link org.springframework.security.web.firewall.RequestRejectedException}
	 */
	public CompositeRequestRejectedHandler(RequestRejectedHandler... requestRejectedhandlers) {
		Assert.notEmpty(requestRejectedhandlers, "requestRejectedhandlers cannot be empty");
		this.requestRejectedhandlers = Arrays.asList(requestRejectedhandlers);
	}

	@Override
	public void handle(HttpServletRequest request, HttpServletResponse response,
			RequestRejectedException requestRejectedException) throws IOException, ServletException {
		for (RequestRejectedHandler requestRejectedhandler : this.requestRejectedhandlers) {
			requestRejectedhandler.handle(request, response, requestRejectedException);
		}
	}

}
