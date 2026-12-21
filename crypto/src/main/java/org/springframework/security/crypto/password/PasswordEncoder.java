/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.crypto.password;

import org.jspecify.annotations.Nullable;

import org.springframework.lang.Contract;

/**
 * Service interface for encoding passwords.
 *
 * The preferred implementation is
 * {@link org.springframework.security.crypto.argon2.Argon2PasswordEncoder}. For
 * applications, use
 * {@link org.springframework.security.crypto.factory.PasswordEncoderFactories#createDelegatingPasswordEncoder()}
 * so that new passwords are encoded with the current algorithm and existing hashes can
 * still be verified.
 *
 * @author Keith Donald
 * @author Rob Winch
 */
public interface PasswordEncoder {

	/**
	 * Encode the raw password. Generally, a good encoding algorithm uses an adaptive one
	 * way function.
	 * @param rawPassword a password that has not been encoded. The value can be null in
	 * the event that the user has no password; in which case the result must be null.
	 * @return A non-null encoded password, unless the rawPassword was null in which case
	 * the result must be null.
	 */
	@Contract("!null -> !null; null -> null")
	@Nullable String encode(@Nullable CharSequence rawPassword);

	/**
	 * Verify the encoded password obtained from storage matches the submitted raw
	 * password after it too is encoded. Returns true if the passwords match, false if
	 * they do not. The stored password itself is never decoded. Never true if either
	 * rawPassword or encodedPassword is null or an empty String.
	 * @param rawPassword the raw password to encode and match.
	 * @param encodedPassword the encoded password from storage to compare with.
	 * @return true if the raw password, after encoding, matches the encoded password from
	 * storage.
	 */
	boolean matches(@Nullable CharSequence rawPassword, @Nullable String encodedPassword);

	/**
	 * Returns true if the encoded password should be encoded again for better security,
	 * else false. The default implementation always returns false.
	 * @param encodedPassword the encoded password to check. Possibly null if the user did
	 * not have a password.
	 * @return true if the encoded password should be encoded again for better security,
	 * else false. If encodedPassword is null (the user didn't have a password), then
	 * always false.
	 */
	default boolean upgradeEncoding(@Nullable String encodedPassword) {
		return false;
	}

}
