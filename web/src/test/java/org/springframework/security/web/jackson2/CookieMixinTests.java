/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.jackson2;

import java.io.IOException;

import com.fasterxml.jackson.core.JsonProcessingException;
import jakarta.servlet.http.Cookie;
import org.json.JSONException;
import org.junit.jupiter.api.Test;
import org.skyscreamer.jsonassert.JSONAssert;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * @author Jitendra Singh
 * @since 4.2
 */
public class CookieMixinTests extends AbstractMixinTests {

	// @formatter:off
	private static final String COOKIE_JSON = "{" +
		"	\"@class\": \"jakarta.servlet.http.Cookie\"," +
		"	\"name\": \"demo\"," +
		"	\"value\": \"cookie1\"," +
		"	\"attributes\":{\"@class\":\"java.util.Collections$EmptyMap\"}," +
		"	\"comment\": null," +
		"	\"maxAge\": -1," +
		"	\"path\": null," +
		"	\"secure\": false," +
		"	\"version\": 0," +
		"	\"domain\": null" +
		"}";
	// @formatter:on

	// @formatter:off
	private static final String COOKIE_HTTP_ONLY_JSON = "{" +
		"	\"@class\": \"jakarta.servlet.http.Cookie\"," +
		"	\"name\": \"demo\"," +
		"	\"value\": \"cookie1\"," +
		"	\"attributes\":{\"@class\":\"java.util.Collections$UnmodifiableMap\", \"HttpOnly\": \"\"}," +
		"	\"comment\": null," +
		"	\"maxAge\": -1," +
		"	\"path\": null," +
		"	\"secure\": false," +
		"	\"version\": 0," +
		"	\"domain\": null" +
		"}";
	// @formatter:on

	@Test
	public void serializeCookie() throws JsonProcessingException, JSONException {
		Cookie cookie = new Cookie("demo", "cookie1");
		String actualString = this.mapper.writeValueAsString(cookie);
		JSONAssert.assertEquals(COOKIE_JSON, actualString, true);
	}

	@Test
	public void deserializeCookie() throws IOException {
		Cookie cookie = this.mapper.readValue(COOKIE_JSON, Cookie.class);
		assertThat(cookie).isNotNull();
		assertThat(cookie.getName()).isEqualTo("demo");
		assertThat(cookie.getDomain()).isEqualTo("");
		assertThat(cookie.isHttpOnly()).isFalse();
	}

	@Test
	public void serializeCookieWithHttpOnly() throws JsonProcessingException, JSONException {
		Cookie cookie = new Cookie("demo", "cookie1");
		cookie.setHttpOnly(true);
		String actualString = this.mapper.writeValueAsString(cookie);
		JSONAssert.assertEquals(COOKIE_HTTP_ONLY_JSON, actualString, true);
	}

	@Test
	public void deserializeCookieWithHttpOnly() throws IOException {
		Cookie cookie = this.mapper.readValue(COOKIE_HTTP_ONLY_JSON, Cookie.class);
		assertThat(cookie).isNotNull();
		assertThat(cookie.getName()).isEqualTo("demo");
		assertThat(cookie.getDomain()).isEqualTo("");
		assertThat(cookie.isHttpOnly()).isEqualTo(true);
	}

}
