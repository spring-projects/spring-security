/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.crypto.argon2;

import java.util.concurrent.Semaphore;

import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.bouncycastle.crypto.params.Argon2Parameters;
import org.jspecify.annotations.Nullable;

import org.springframework.security.crypto.keygen.BytesKeyGenerator;
import org.springframework.security.crypto.keygen.KeyGenerators;
import org.springframework.security.crypto.password.AbstractValidatingPasswordEncoder;

/**
 * <p>
 * Implementation of PasswordEncoder that uses the Argon2 hashing function. Clients can
 * optionally supply the length of the salt to use, the length of the generated hash, a
 * cpu cost parameter, a memory cost parameter and a parallelization parameter.
 * </p>
 *
 * <p>
 * Note:
 * </p>
 * <p>
 * The currently implementation uses Bouncy castle which does not exploit
 * parallelism/optimizations that password crackers will, so there is an unnecessary
 * asymmetry between attacker and defender.
 * </p>
 *
 * @author Simeon Macke
 * @since 5.3
 */
public class Argon2PasswordEncoder extends AbstractValidatingPasswordEncoder {

	private static final int DEFAULT_SALT_LENGTH = 16;

	private static final int DEFAULT_HASH_LENGTH = 32;

	private static final int DEFAULT_PARALLELISM = 1;

	private static final int DEFAULT_MEMORY = 1 << 14;

	private static final int DEFAULT_ITERATIONS = 2;

	/**
	 * OWASP Argon2id minimum memory cost, in kibibytes (19 MiB).
	 */
	private static final int OWASP_ARGON2ID_MEMORY_KIB = 19 * 1024;

	/**
	 * Default maximum number of concurrent Argon2 computations used by
	 * {@link #defaultsForSpringSecurity_v7_3()}. Each computation with those parameters
	 * allocates about 19 MiB, so a limit of 10 bounds peak Argon2 memory near 190 MiB
	 * when many logins run at once.
	 * @since 7.3
	 */
	public static final int DEFAULT_CONCURRENCY_LIMIT = 10;

	private final Log logger = LogFactory.getLog(getClass());

	private final int hashLength;

	private final int parallelism;

	private final int memory;

	private final int iterations;

	private final BytesKeyGenerator saltGenerator;

	private final @Nullable Semaphore semaphore;

	/**
	 * Constructs an Argon2 password encoder with the provided parameters. Concurrent
	 * hashing is not limited. Use
	 * {@link #Argon2PasswordEncoder(int, int, int, int, int, int)} to bound peak memory.
	 * @param saltLength the salt length (in bytes)
	 * @param hashLength the hash length (in bytes)
	 * @param parallelism the parallelism
	 * @param memory the memory cost
	 * @param iterations the number of iterations
	 */
	public Argon2PasswordEncoder(int saltLength, int hashLength, int parallelism, int memory, int iterations) {
		this(saltLength, hashLength, parallelism, memory, iterations, null);
	}

	/**
	 * Constructs an Argon2 password encoder with the provided parameters and a limit on
	 * concurrent hashing and verification.
	 * <p>
	 * Argon2 allocates {@code memory} kibibytes for each computation. The limit is the
	 * maximum number of {@link #encode} and {@link #matches} computations that may run at
	 * the same time on this encoder. Additional callers wait, in arrival order, until a
	 * computation finishes. If the waiting thread is interrupted, the interrupt flag is
	 * restored and an {@link IllegalStateException} is thrown.
	 * </p>
	 * @param saltLength the salt length (in bytes)
	 * @param hashLength the hash length (in bytes)
	 * @param parallelism the parallelism
	 * @param memory the memory cost
	 * @param iterations the number of iterations
	 * @param concurrencyLimit the maximum number of concurrent Argon2 computations. Must
	 * be at least 1
	 * @throws IllegalArgumentException if {@code concurrencyLimit} is less than 1
	 * @since 7.3
	 */
	public Argon2PasswordEncoder(int saltLength, int hashLength, int parallelism, int memory, int iterations,
			int concurrencyLimit) {
		this(saltLength, hashLength, parallelism, memory, iterations, semaphore(concurrencyLimit));
	}

	private Argon2PasswordEncoder(int saltLength, int hashLength, int parallelism, int memory, int iterations,
			@Nullable Semaphore semaphore) {
		this.hashLength = hashLength;
		this.parallelism = parallelism;
		this.memory = memory;
		this.iterations = iterations;
		this.saltGenerator = KeyGenerators.secureRandom(saltLength);
		this.semaphore = semaphore;
	}

	private static Semaphore semaphore(int concurrencyLimit) {
		if (concurrencyLimit < 1) {
			throw new IllegalArgumentException("concurrencyLimit must be at least 1");
		}
		return new Semaphore(concurrencyLimit, true);
	}

	/**
	 * Constructs an Argon2 password encoder with a salt length of 16 bytes, a hash length
	 * of 32 bytes, parallelism of 1, memory cost of {@code 1 << 12} and 3 iterations.
	 * @return the {@link Argon2PasswordEncoder}
	 * @since 5.8
	 * @deprecated Use {@link #defaultsForSpringSecurity_v7_3()} instead
	 */
	@Deprecated
	public static Argon2PasswordEncoder defaultsForSpringSecurity_v5_2() {
		return new Argon2PasswordEncoder(16, 32, 1, 1 << 12, 3);
	}

	/**
	 * Constructs an Argon2 password encoder with a salt length of 16 bytes, a hash length
	 * of 32 bytes, parallelism of 1, memory cost of {@code 1 << 14} and 2 iterations.
	 * @return the {@link Argon2PasswordEncoder}
	 * @since 5.8
	 * @deprecated Use {@link #defaultsForSpringSecurity_v7_3()} instead
	 */
	@Deprecated
	public static Argon2PasswordEncoder defaultsForSpringSecurity_v5_8() {
		return new Argon2PasswordEncoder(DEFAULT_SALT_LENGTH, DEFAULT_HASH_LENGTH, DEFAULT_PARALLELISM, DEFAULT_MEMORY,
				DEFAULT_ITERATIONS);
	}

	/**
	 * Constructs an Argon2 password encoder with a salt length of 16 bytes, a hash length
	 * of 32 bytes, parallelism of 1, memory cost of 19 MiB ({@code 19456} KiB) and 2
	 * iterations.
	 * <p>
	 * These are the <a href=
	 * "https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html#argon2id">OWASP</a>
	 * recommended minimum Argon2id parameters. {@code PasswordEncoderFactories} uses this
	 * parameter set when encoding new passwords. The hash is Argon2id. At most
	 * {@link #DEFAULT_CONCURRENCY_LIMIT} computations run at the same time on the
	 * returned encoder.
	 * </p>
	 * @return the {@link Argon2PasswordEncoder}
	 * @since 7.3
	 */
	public static Argon2PasswordEncoder defaultsForSpringSecurity_v7_3() {
		return defaultsForSpringSecurity_v7_3(DEFAULT_CONCURRENCY_LIMIT);
	}

	/**
	 * Constructs an Argon2 password encoder with the
	 * {@link #defaultsForSpringSecurity_v7_3()} parameters and the given concurrency
	 * limit.
	 * @param concurrencyLimit the maximum number of concurrent Argon2 computations. Must
	 * be at least 1
	 * @return the {@link Argon2PasswordEncoder}
	 * @throws IllegalArgumentException if {@code concurrencyLimit} is less than 1
	 * @since 7.3
	 * @see #DEFAULT_CONCURRENCY_LIMIT
	 */
	public static Argon2PasswordEncoder defaultsForSpringSecurity_v7_3(int concurrencyLimit) {
		return new Argon2PasswordEncoder(DEFAULT_SALT_LENGTH, DEFAULT_HASH_LENGTH, DEFAULT_PARALLELISM,
				OWASP_ARGON2ID_MEMORY_KIB, DEFAULT_ITERATIONS, concurrencyLimit);
	}

	@Override
	protected String encodeNonNullPassword(String rawPassword) {
		byte[] salt = this.saltGenerator.generateKey();
		byte[] hash = new byte[this.hashLength];
		// @formatter:off
		Argon2Parameters params = new Argon2Parameters
				.Builder(Argon2Parameters.ARGON2_id)
				.withSalt(salt)
				.withParallelism(this.parallelism)
				.withMemoryAsKB(this.memory)
				.withIterations(this.iterations)
				.build();
		// @formatter:on
		boolean acquired = false;
		try {
			acquired = acquirePermit();
			generateBytes(rawPassword, params, hash);
		}
		finally {
			releasePermit(acquired);
		}
		return Argon2EncodingUtils.encode(hash, params);
	}

	@Override
	protected boolean matchesNonNull(String rawPassword, String encodedPassword) {
		Argon2EncodingUtils.Argon2Hash decoded;
		try {
			decoded = Argon2EncodingUtils.decode(encodedPassword);
		}
		catch (IllegalArgumentException ex) {
			this.logger.warn("Malformed password hash", ex);
			return false;
		}
		byte[] hashBytes = new byte[decoded.getHash().length];
		boolean acquired = false;
		try {
			acquired = acquirePermit();
			generateBytes(rawPassword, decoded.getParameters(), hashBytes);
		}
		finally {
			releasePermit(acquired);
		}
		return constantTimeArrayEquals(decoded.getHash(), hashBytes);
	}

	/**
	 * Runs the Argon2 computation. Package-private so tests can observe concurrency
	 * without changing the public API.
	 * @param rawPassword the password to hash
	 * @param params the Argon2 parameters
	 * @param hash the output buffer
	 */
	void generateBytes(String rawPassword, Argon2Parameters params, byte[] hash) {
		Argon2BytesGenerator generator = new Argon2BytesGenerator();
		generator.init(params);
		generator.generateBytes(rawPassword.toCharArray(), hash);
	}

	private boolean acquirePermit() {
		Semaphore semaphore = this.semaphore;
		if (semaphore == null) {
			return false;
		}
		try {
			semaphore.acquire();
			return true;
		}
		catch (InterruptedException ex) {
			Thread.currentThread().interrupt();
			throw new IllegalStateException("Interrupted while waiting to perform Argon2 hashing", ex);
		}
	}

	private void releasePermit(boolean acquired) {
		Semaphore semaphore = this.semaphore;
		if (acquired && semaphore != null) {
			semaphore.release();
		}
	}

	@Override
	protected boolean upgradeEncodingNonNull(String encodedPassword) {
		Argon2Parameters parameters = Argon2EncodingUtils.decode(encodedPassword).getParameters();
		return parameters.getMemory() < this.memory || parameters.getIterations() < this.iterations;
	}

	private static boolean constantTimeArrayEquals(byte[] expected, byte[] actual) {
		if (expected.length != actual.length) {
			return false;
		}
		int result = 0;
		for (int i = 0; i < expected.length; i++) {
			result |= expected[i] ^ actual[i];
		}
		return result == 0;
	}

}
