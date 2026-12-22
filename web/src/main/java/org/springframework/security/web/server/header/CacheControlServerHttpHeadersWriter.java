/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.server.header;

import reactor.core.publisher.Mono;

import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.web.server.ServerWebExchange;

/**
 * Writes cache control related headers.
 *
 * <pre>
 * Cache-Control: no-cache, no-store, max-age=0, must-revalidate
 * Pragma: no-cache
 * Expires: 0
 * </pre>
 *
 * @author Rob Winch
 * @since 5.0
 */
public class CacheControlServerHttpHeadersWriter implements ServerHttpHeadersWriter {

	/**
	 * The value for expires value.
	 */
	public static final String EXPIRES_VALUE = "0";

	/**
	 * The value for pragma value.
	 */
	public static final String PRAGMA_VALUE = "no-cache";

	/**
	 * The value for cache control value.
	 */
	public static final String CACHE_CONTROL_VALUE = "no-cache, no-store, max-age=0, must-revalidate";

	/**
	 * The value for the cache control value.
	 * @deprecated Please use {@link #CACHE_CONTROL_VALUE}
	 */
	@Deprecated(forRemoval = true, since = "7.0")
	public static final String CACHE_CONTRTOL_VALUE = CACHE_CONTROL_VALUE;

	/**
	 * The delegate to write all the cache control related headers.
	 */
	private static final ServerHttpHeadersWriter CACHE_HEADERS = StaticServerHttpHeadersWriter.builder()
		.header(HttpHeaders.CACHE_CONTROL, CacheControlServerHttpHeadersWriter.CACHE_CONTROL_VALUE)
		.header(HttpHeaders.PRAGMA, CacheControlServerHttpHeadersWriter.PRAGMA_VALUE)
		.header(HttpHeaders.EXPIRES, CacheControlServerHttpHeadersWriter.EXPIRES_VALUE)
		.build();

	@Override
	public Mono<Void> writeHttpHeaders(ServerWebExchange exchange) {
		if (exchange.getResponse().getStatusCode() == HttpStatus.NOT_MODIFIED) {
			return Mono.empty();
		}
		return CACHE_HEADERS.writeHttpHeaders(exchange);
	}

}
