/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.access.intercept;

import org.jspecify.annotations.Nullable;

import org.springframework.util.Assert;

/**
 * Represents a request URL pattern and optional HTTP method to be secured.
 *
 * @author Luke Taylor
 * @since 2.0
 */
public class RequestKey {

	private final String url;

	private final @Nullable String method;

	public RequestKey(String url) {
		this(url, null);
	}

	public RequestKey(String url, @Nullable String method) {
		Assert.notNull(url, "url cannot be null");
		this.url = url;
		this.method = method;
	}

	String getUrl() {
		return this.url;
	}

	@Nullable String getMethod() {
		return this.method;
	}

	@Override
	public boolean equals(@Nullable Object obj) {
		if (!(obj instanceof RequestKey key)) {
			return false;
		}
		if (!this.url.equals(key.url)) {
			return false;
		}
		if (this.method == null) {
			return key.method == null;
		}
		return this.method.equals(key.method);
	}

	@Override
	public int hashCode() {
		int result = this.url.hashCode();
		result = 31 * result + ((this.method != null) ? this.method.hashCode() : 0);
		return result;
	}

	@Override
	public String toString() {
		StringBuilder sb = new StringBuilder(this.url.length() + 7);
		sb.append("[");
		if (this.method != null) {
			sb.append(this.method).append(",");
		}
		sb.append(this.url);
		sb.append("]");
		return sb.toString();
	}

}
