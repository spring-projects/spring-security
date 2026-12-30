/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.crypto.password;

import org.jspecify.annotations.Nullable;

import org.springframework.lang.Contract;

/**
 * An abstract {@link PasswordEncoder} that implementers can use for expecting the
 * password to be non-{@code null}. Each common password API method is accompanied with an
 * abstract method with a {@code NonNull} prefix. By implementing this, the concrete class
 * is specifying what to do with the password when it is non-{@code null}, allowing this
 * class to handle the {@code null} case.
 *
 * @author Rob Winch
 * @since 7.0
 */
public abstract class AbstractValidatingPasswordEncoder implements PasswordEncoder {

	@Override
	@Contract("!null -> !null; null -> null")
	public final @Nullable String encode(@Nullable CharSequence rawPassword) {
		if (rawPassword == null) {
			return null;
		}
		return encodeNonNullPassword(rawPassword.toString());
	}

	protected abstract String encodeNonNullPassword(String rawPassword);

	@Override
	public final boolean matches(@Nullable CharSequence rawPassword, @Nullable String encodedPassword) {
		if (rawPassword == null || rawPassword.isEmpty() || encodedPassword == null || encodedPassword.isEmpty()) {
			return false;
		}
		return matchesNonNull(rawPassword.toString(), encodedPassword);
	}

	protected abstract boolean matchesNonNull(String rawPassword, String encodedPassword);

	@Override
	public final boolean upgradeEncoding(@Nullable String encodedPassword) {
		if (encodedPassword == null || encodedPassword.isEmpty()) {
			return false;
		}
		return upgradeEncodingNonNull(encodedPassword);
	}

	protected boolean upgradeEncodingNonNull(String encodedPassword) {
		return false;
	}

}
