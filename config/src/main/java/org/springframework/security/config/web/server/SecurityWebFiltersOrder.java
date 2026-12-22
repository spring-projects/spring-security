/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.config.web.server;

/**
 * The default order of filters used in WebFlux security configuration.
 *
 * @author Rob Winch
 * @since 5.0
 */
public enum SecurityWebFiltersOrder {

	FIRST(Integer.MIN_VALUE),

	HTTP_HEADERS_WRITER,

	/**
	 * Instance of HttpsRedirectWebFilter.
	 * {@link org.springframework.security.web.server.transport.HttpsRedirectWebFilter}
	 */
	HTTPS_REDIRECT,

	/**
	 * Instance of CorsWebFilter.
	 * {@link org.springframework.web.cors.reactive.CorsWebFilter}
	 */
	CORS,

	/**
	 * Instance of CsrfWebFilter.
	 * {@link org.springframework.security.web.server.csrf.CsrfWebFilter}
	 */
	CSRF,

	/**
	 * Instance of ReactorContextWebFilter.
	 * {@link org.springframework.security.web.server.context.ReactorContextWebFilter}
	 */
	REACTOR_CONTEXT,

	/**
	 * Instance of AuthenticationWebFilter.
	 */
	HTTP_BASIC,

	/**
	 * Instance of AuthenticationWebFilter.
	 */
	FORM_LOGIN, AUTHENTICATION,

	/**
	 * Instance of AnonymousAuthenticationWebFilter.
	 */
	ANONYMOUS_AUTHENTICATION,

	OAUTH2_AUTHORIZATION_CODE,

	LOGIN_PAGE_GENERATING,

	LOGOUT_PAGE_GENERATING,

	/**
	 * Instance of GenerateOneTimeTokenWebFilter.
	 * {@link org.springframework.security.web.server.authentication.ott.GenerateOneTimeTokenWebFilter}
	 */
	ONE_TIME_TOKEN,

	/**
	 * Instance of OneTimeTokenSubmitPageGeneratingWebFilter.
	 * {@link org.springframework.security.web.server.ui.OneTimeTokenSubmitPageGeneratingWebFilter}
	 */
	ONE_TIME_TOKEN_SUBMIT_PAGE_GENERATING,

	/**
	 * Instance of SecurityContextServerWebExchangeWebFilter.
	 * {@link org.springframework.security.web.server.context.SecurityContextServerWebExchangeWebFilter}
	 */
	SECURITY_CONTEXT_SERVER_WEB_EXCHANGE,

	/**
	 * Instance of ServerRequestCacheWebFilter.
	 * {@link org.springframework.security.web.server.savedrequest.ServerRequestCacheWebFilter}
	 */
	SERVER_REQUEST_CACHE,

	LOGOUT,

	EXCEPTION_TRANSLATION,

	AUTHORIZATION,

	LAST(Integer.MAX_VALUE);

	private static final int INTERVAL = 100;

	private final int order;

	SecurityWebFiltersOrder() {
		this.order = ordinal() * INTERVAL;
	}

	SecurityWebFiltersOrder(int order) {
		this.order = order;
	}

	public int getOrder() {
		return this.order;
	}

}
