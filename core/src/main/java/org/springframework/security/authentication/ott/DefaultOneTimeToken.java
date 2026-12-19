/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.authentication.ott;

import java.io.Serial;
import java.time.Instant;

import org.springframework.util.Assert;

/**
 * A default implementation of {@link OneTimeToken}.
 *
 * @author Marcus da Coregio
 * @since 6.4
 */
public class DefaultOneTimeToken implements OneTimeToken {

	@Serial
	private static final long serialVersionUID = -1545822943352278549L;

	private final String token;

	private final String username;

	private final Instant expireAt;

	public DefaultOneTimeToken(String token, String username, Instant expireAt) {
		Assert.hasText(token, "token cannot be empty");
		Assert.hasText(username, "username cannot be empty");
		Assert.notNull(expireAt, "expireAt cannot be null");
		this.token = token;
		this.username = username;
		this.expireAt = expireAt;
	}

	@Override
	public String getTokenValue() {
		return this.token;
	}

	@Override
	public String getUsername() {
		return this.username;
	}

	public Instant getExpiresAt() {
		return this.expireAt;
	}

}
