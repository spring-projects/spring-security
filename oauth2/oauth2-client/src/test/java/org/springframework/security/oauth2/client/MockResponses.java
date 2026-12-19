/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.client;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

import okhttp3.mockwebserver.MockResponse;

import org.springframework.core.io.ClassPathResource;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;

/**
 * @author Steve Riesenberg
 */
public final class MockResponses {

	private MockResponses() {
	}

	public static MockResponse json(String path) {
		try {
			String json = new ClassPathResource(path).getContentAsString(StandardCharsets.UTF_8);
			return new MockResponse().setHeader(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_JSON_VALUE)
				.setBody(json);
		}
		catch (IOException ex) {
			throw new RuntimeException("Unable to read %s as a classpath resource".formatted(path), ex);
		}
	}

}
