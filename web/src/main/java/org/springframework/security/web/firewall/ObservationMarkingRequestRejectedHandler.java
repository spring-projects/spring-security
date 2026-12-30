/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.firewall;

import java.io.IOException;

import io.micrometer.observation.Observation;
import io.micrometer.observation.ObservationRegistry;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

public final class ObservationMarkingRequestRejectedHandler implements RequestRejectedHandler {

	private final ObservationRegistry registry;

	public ObservationMarkingRequestRejectedHandler(ObservationRegistry registry) {
		this.registry = registry;
	}

	@Override
	public void handle(HttpServletRequest request, HttpServletResponse response, RequestRejectedException exception)
			throws IOException, ServletException {
		Observation observation = this.registry.getCurrentObservation();
		if (observation != null) {
			observation.error(exception);
		}
	}

}
