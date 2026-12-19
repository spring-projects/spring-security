/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.htmlunit.server;

import java.io.IOException;

import org.htmlunit.WebClient;
import org.htmlunit.WebConnection;
import org.htmlunit.WebRequest;
import org.htmlunit.WebResponse;

import org.springframework.lang.Nullable;
import org.springframework.test.web.reactive.server.FluxExchangeResult;
import org.springframework.test.web.reactive.server.WebTestClient;
import org.springframework.util.Assert;

/**
 * @author Rob Winch
 * @since 5.0
 */
public class WebTestClientWebConnection implements WebConnection {

	private final WebTestClient webTestClient;

	private final String contextPath;

	private final HtmlUnitWebTestClient requestBuilder;

	private WebClient webClient;

	public WebTestClientWebConnection(WebTestClient webTestClient, WebClient webClient) {
		this(webTestClient, webClient, "");
	}

	public WebTestClientWebConnection(WebTestClient webTestClient, WebClient webClient, String contextPath) {
		Assert.notNull(webTestClient, "MockMvc must not be null");
		Assert.notNull(webClient, "WebClient must not be null");
		validateContextPath(contextPath);
		this.webClient = webClient;
		this.webTestClient = webTestClient;
		this.contextPath = contextPath;
		this.requestBuilder = new HtmlUnitWebTestClient(this.webClient, this.webTestClient);
	}

	/**
	 * Validate the supplied {@code contextPath}.
	 * <p>
	 * If the value is not {@code null}, it must conform to
	 * {@link jakarta.servlet.http.HttpServletRequest#getContextPath()} which states that
	 * it can be an empty string and otherwise must start with a "/" character and not end
	 * with a "/" character.
	 * @param contextPath the path to validate
	 */
	static void validateContextPath(@Nullable String contextPath) {
		if (contextPath == null || "".equals(contextPath)) {
			return;
		}
		Assert.isTrue(contextPath.startsWith("/"), () -> "contextPath '" + contextPath + "' must start with '/'.");
		Assert.isTrue(!contextPath.endsWith("/"), () -> "contextPath '" + contextPath + "' must not end with '/'.");
	}

	public void setWebClient(WebClient webClient) {
		Assert.notNull(webClient, "WebClient must not be null");
		this.webClient = webClient;
	}

	@Override
	public WebResponse getResponse(WebRequest webRequest) throws IOException {
		long startTime = System.currentTimeMillis();
		FluxExchangeResult<String> exchangeResult = this.requestBuilder.getResponse(webRequest);
		webRequest.setUrl(exchangeResult.getUrl().toURL());
		return new MockWebResponseBuilder(startTime, webRequest, exchangeResult).build();
	}

	@Override
	public void close() {
	}

}
