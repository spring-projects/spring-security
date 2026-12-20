/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.authentication.ott;

import java.time.Duration;
import java.util.UUID;

import org.springframework.util.Assert;

/**
 * Class to store information related to an One-Time Token authentication request.
 *
 * @author Marcus da Coregio
 * @author Max Batiscev
 * @since 6.4
 */
public class GenerateOneTimeTokenRequest {

	private static final Duration DEFAULT_EXPIRES_IN = Duration.ofMinutes(5);

	private final String username;

	private final Duration expiresIn;

	private final String tokenValue;

	public GenerateOneTimeTokenRequest(String username) {
		this(username, DEFAULT_EXPIRES_IN);
	}

	public GenerateOneTimeTokenRequest(String username, Duration expiresIn) {
		Assert.hasText(username, "username cannot be empty");
		Assert.notNull(expiresIn, "expiresIn cannot be null");
		this.username = username;
		this.expiresIn = expiresIn;
		this.tokenValue = UUID.randomUUID().toString();
	}

	public GenerateOneTimeTokenRequest(String username, Duration expiresIn, String tokenValue) {
		Assert.hasText(username, "username cannot be empty");
		Assert.hasText(tokenValue, "tokenValue cannot be empty");
		Assert.notNull(expiresIn, "expiresIn cannot be null");
		this.username = username;
		this.expiresIn = expiresIn;
		this.tokenValue = tokenValue;
	}

	public String getUsername() {
		return this.username;
	}

	public Duration getExpiresIn() {
		return this.expiresIn;
	}

	public String getTokenValue() {
		return this.tokenValue;
	}

}
