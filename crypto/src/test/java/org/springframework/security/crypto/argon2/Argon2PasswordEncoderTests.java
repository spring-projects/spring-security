/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.crypto.argon2;

import java.lang.reflect.Field;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import org.bouncycastle.crypto.params.Argon2Parameters;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.Mockito;
import org.mockito.junit.jupiter.MockitoExtension;

import org.springframework.security.crypto.keygen.BytesKeyGenerator;
import org.springframework.security.crypto.password.AbstractPasswordEncoderValidationTests;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.assertj.core.api.Assertions.assertThatIllegalStateException;

/**
 * @author Simeon Macke
 */
@ExtendWith(MockitoExtension.class)
public class Argon2PasswordEncoderTests extends AbstractPasswordEncoderValidationTests {

	@Mock
	private BytesKeyGenerator keyGeneratorMock;

	@BeforeEach
	void setup() {
		setEncoder(Argon2PasswordEncoder.defaultsForSpringSecurity_v5_2());
	}

	@Test
	public void encodedNonNullPasswordDoesNotEqualPassword() {
		String result = getEncoder().encode("password");
		assertThat(result).isNotEqualTo("password");
	}

	@Test
	public void encodedNonNullPasswordWhenEqualPasswordThenMatches() {
		String result = getEncoder().encode("password");
		assertThat(getEncoder().matches("password", result)).isTrue();
	}

	@Test
	public void encodedNonNullPasswordWhenEqualWithUnicodeThenMatches() {
		String result = getEncoder().encode("passw\u9292rd");
		assertThat(getEncoder().matches("pass\u9292\u9292rd", result)).isFalse();
		assertThat(getEncoder().matches("passw\u9292rd", result)).isTrue();
	}

	@Test
	public void encodedNonNullPasswordWhenNotEqualThenNotMatches() {
		String result = getEncoder().encode("password");
		assertThat(getEncoder().matches("bogus", result)).isFalse();
	}

	@Test
	public void encodedNonNullPasswordWhenEqualPasswordWithCustomParamsThenMatches() {
		setEncoder(new Argon2PasswordEncoder(20, 64, 4, 256, 4));
		String result = getEncoder().encode("password");
		assertThat(getEncoder().matches("password", result)).isTrue();
	}

	@Test
	public void encodedNonNullPasswordWhenRanTwiceThenResultsNotEqual() {
		String password = "secret";
		assertThat(getEncoder().encode(password)).isNotEqualTo(getEncoder().encode(password));
	}

	@Test
	public void encodedNonNullPasswordWhenRanTwiceWithCustomParamsThenNotEquals() {
		setEncoder(new Argon2PasswordEncoder(20, 64, 4, 256, 4));
		String password = "secret";
		assertThat(getEncoder().encode(password)).isNotEqualTo(getEncoder().encode(password));
	}

	@Test
	public void matchesWhenGeneratedWithDifferentEncoderThenTrue() {
		Argon2PasswordEncoder oldEncoder = new Argon2PasswordEncoder(20, 64, 4, 256, 4);
		Argon2PasswordEncoder newEncoder = Argon2PasswordEncoder.defaultsForSpringSecurity_v5_2();
		String password = "secret";
		String oldEncodedPassword = oldEncoder.encode(password);
		assertThat(newEncoder.matches(password, oldEncodedPassword)).isTrue();
	}

	@Test
	public void matchesWhenEncodedPassIsNullThenFalse() {
		assertThat(getEncoder().matches("password", null)).isFalse();
	}

	@Test
	public void matchesWhenEncodedPassIsEmptyThenFalse() {
		assertThat(getEncoder().matches("password", "")).isFalse();
	}

	@Test
	public void matchesWhenEncodedPassIsBogusThenFalse() {
		assertThat(getEncoder().matches("password", "012345678901234567890123456789")).isFalse();
	}

	@Test
	public void encodedNonNullPasswordWhenUsingPredictableSaltThenEqualTestHash() throws Exception {
		injectPredictableSaltGen();
		String hash = getEncoder().encode("sometestpassword");
		assertThat(hash).isEqualTo(
				"$argon2id$v=19$m=4096,t=3,p=1$QUFBQUFBQUFBQUFBQUFBQQ$hmmTNyJlwbb6HAvFoHFWF+u03fdb0F2qA+39oPlcAqo");
	}

	@Test
	public void encodedNonNullPasswordWhenUsingPredictableSaltWithCustomParamsThenEqualTestHash() throws Exception {
		setEncoder(new Argon2PasswordEncoder(16, 32, 4, 512, 5));
		injectPredictableSaltGen();
		String hash = getEncoder().encode("sometestpassword");
		assertThat(hash).isEqualTo(
				"$argon2id$v=19$m=512,t=5,p=4$QUFBQUFBQUFBQUFBQUFBQQ$PNv4C3K50bz3rmON+LtFpdisD7ePieLNq+l5iUHgc1k");
	}

	@Test
	@SuppressWarnings("deprecation")
	public void encodedNonNullPasswordWhenUsingPredictableSaltWithDefaultsForSpringSecurity_v5_8ThenEqualTestHash()
			throws Exception {
		setEncoder(Argon2PasswordEncoder.defaultsForSpringSecurity_v5_8());
		injectPredictableSaltGen();
		String hash = getEncoder().encode("sometestpassword");
		assertThat(hash).isEqualTo(
				"$argon2id$v=19$m=16384,t=2,p=1$QUFBQUFBQUFBQUFBQUFBQQ$zGt5MiNPSUOo4/7jBcJMayCPfcsLJ4c0WUxhwGDIYPw");
	}

	@Test
	public void encodedNonNullPasswordWhenUsingPredictableSaltWithDefaultsForSpringSecurity_v7_3ThenEqualTestHash()
			throws Exception {
		setEncoder(Argon2PasswordEncoder.defaultsForSpringSecurity_v7_3());
		injectPredictableSaltGen();
		String hash = getEncoder().encode("sometestpassword");
		assertThat(hash).isEqualTo(
				"$argon2id$v=19$m=19456,t=2,p=1$QUFBQUFBQUFBQUFBQUFBQQ$BbkZfEEdDyApvBsRC11xaIKLOPek5yqCIYJkHbRNIzQ");
	}

	@Test
	@SuppressWarnings("deprecation")
	public void upgradeEncodingWhenV5_8HashAndV7_3EncoderThenTrue() {
		Argon2PasswordEncoder oldEncoder = Argon2PasswordEncoder.defaultsForSpringSecurity_v5_8();
		Argon2PasswordEncoder newEncoder = Argon2PasswordEncoder.defaultsForSpringSecurity_v7_3();
		String hash = oldEncoder.encode("password");
		assertThat(newEncoder.matches("password", hash)).isTrue();
		assertThat(newEncoder.upgradeEncoding(hash)).isTrue();
	}

	@Test
	public void upgradeEncodingWhenV7_3HashAndV7_3EncoderThenFalse() {
		Argon2PasswordEncoder encoder = Argon2PasswordEncoder.defaultsForSpringSecurity_v7_3();
		String hash = encoder.encode("password");
		assertThat(encoder.matches("password", hash)).isTrue();
		assertThat(encoder.upgradeEncoding(hash)).isFalse();
	}

	@Test
	public void upgradeEncodingWhenSameEncodingThenFalse() {
		String hash = getEncoder().encode("password");
		assertThat(getEncoder().upgradeEncoding(hash)).isFalse();
	}

	@Test
	public void upgradeEncodingWhenSameStandardParamsThenFalse() {
		Argon2PasswordEncoder newEncoder = Argon2PasswordEncoder.defaultsForSpringSecurity_v5_2();
		String hash = getEncoder().encode("password");
		assertThat(newEncoder.upgradeEncoding(hash)).isFalse();
	}

	@Test
	public void upgradeEncodingWhenSameCustomParamsThenFalse() {
		Argon2PasswordEncoder oldEncoder = new Argon2PasswordEncoder(20, 64, 4, 256, 4);
		Argon2PasswordEncoder newEncoder = new Argon2PasswordEncoder(20, 64, 4, 256, 4);
		String hash = oldEncoder.encode("password");
		assertThat(newEncoder.upgradeEncoding(hash)).isFalse();
	}

	@Test
	public void upgradeEncodingWhenHashHasLowerMemoryThenTrue() {
		Argon2PasswordEncoder oldEncoder = new Argon2PasswordEncoder(20, 64, 4, 256, 4);
		Argon2PasswordEncoder newEncoder = new Argon2PasswordEncoder(20, 64, 4, 512, 4);
		String hash = oldEncoder.encode("password");
		assertThat(newEncoder.upgradeEncoding(hash)).isTrue();
	}

	@Test
	public void upgradeEncodingWhenHashHasLowerIterationsThenTrue() {
		Argon2PasswordEncoder oldEncoder = new Argon2PasswordEncoder(20, 64, 4, 256, 4);
		Argon2PasswordEncoder newEncoder = new Argon2PasswordEncoder(20, 64, 4, 256, 5);
		String hash = oldEncoder.encode("password");
		assertThat(newEncoder.upgradeEncoding(hash)).isTrue();
	}

	@Test
	public void upgradeEncodingWhenHashHasHigherParamsThenFalse() {
		Argon2PasswordEncoder oldEncoder = new Argon2PasswordEncoder(20, 64, 4, 256, 4);
		Argon2PasswordEncoder newEncoder = new Argon2PasswordEncoder(20, 64, 4, 128, 3);
		String hash = oldEncoder.encode("password");
		assertThat(newEncoder.upgradeEncoding(hash)).isFalse();
	}

	@Test
	public void upgradeEncodingWhenEncodedPassIsNullThenFalse() {
		assertThat(getEncoder().upgradeEncoding(null)).isFalse();
	}

	@Test
	public void upgradeEncodingWhenEncodedPassIsEmptyThenFalse() {
		assertThat(getEncoder().upgradeEncoding("")).isFalse();
	}

	@Test
	public void upgradeEncodingWhenEncodedPassIsBogusThenThrowException() {
		assertThatIllegalArgumentException().isThrownBy(() -> getEncoder().upgradeEncoding("thisIsNoValidHash"));
	}

	@Test
	public void defaultsForSpringSecurity_v7_3UsesDefaultConcurrencyLimit() {
		assertThat(Argon2PasswordEncoder.DEFAULT_CONCURRENCY_LIMIT).isEqualTo(10);
	}

	@Test
	public void constructorWhenConcurrencyLimitLessThanOneThenThrowException() {
		assertThatIllegalArgumentException().isThrownBy(() -> new Argon2PasswordEncoder(16, 32, 1, 32, 1, 0))
			.withMessage("concurrencyLimit must be at least 1");
		assertThatIllegalArgumentException().isThrownBy(() -> Argon2PasswordEncoder.defaultsForSpringSecurity_v7_3(-1))
			.withMessage("concurrencyLimit must be at least 1");
	}

	@Test
	public void encodeWhenConcurrentThenDoesNotExceedConcurrencyLimit() throws Exception {
		assertConcurrencyLimit((encoder) -> encoder.encode("password"));
	}

	@Test
	public void matchesWhenConcurrentThenDoesNotExceedConcurrencyLimit() throws Exception {
		Argon2PasswordEncoder encoder = new Argon2PasswordEncoder(16, 32, 1, 32, 1);
		String hash = encoder.encode("password");
		assertConcurrencyLimit((limited) -> limited.matches("password", hash));
	}

	@Test
	public void encodeWhenHashingFailsThenPermitIsReleased() throws Exception {
		AtomicBoolean failOnce = new AtomicBoolean(true);
		Argon2PasswordEncoder encoder = new Argon2PasswordEncoder(16, 32, 1, 32, 1, 1) {
			@Override
			void generateBytes(String rawPassword, Argon2Parameters params, byte[] hash) {
				if (failOnce.compareAndSet(true, false)) {
					throw new IllegalStateException("hash failed");
				}
				super.generateBytes(rawPassword, params, hash);
			}
		};
		assertThatIllegalStateException().isThrownBy(() -> encoder.encode("password")).withMessage("hash failed");
		ExecutorService executor = Executors.newSingleThreadExecutor();
		try {
			Future<String> encoded = executor.submit(() -> encoder.encode("password"));
			String hash = encoded.get(5, TimeUnit.SECONDS);
			assertThat(encoder.matches("password", hash)).isTrue();
		}
		finally {
			executor.shutdownNow();
		}
	}

	@Test
	public void matchesWhenEncodedPassIsBogusThenPermitIsReleased() throws Exception {
		Argon2PasswordEncoder encoder = new Argon2PasswordEncoder(16, 32, 1, 32, 1, 1);
		assertThat(encoder.matches("password", "not-an-argon2-hash")).isFalse();
		ExecutorService executor = Executors.newSingleThreadExecutor();
		try {
			Future<String> encoded = executor.submit(() -> encoder.encode("password"));
			String hash = encoded.get(5, TimeUnit.SECONDS);
			assertThat(encoder.matches("password", hash)).isTrue();
		}
		finally {
			executor.shutdownNow();
		}
	}

	@Test
	public void encodeWhenInterruptedWhileWaitingThenRestoresInterruptAndReleasesPermit() throws Exception {
		BlockingArgon2PasswordEncoder encoder = new BlockingArgon2PasswordEncoder(1);
		Thread holder = new Thread(() -> encoder.encode("password"));
		holder.start();
		assertThat(encoder.entered.await(5, TimeUnit.SECONDS)).isTrue();
		AtomicReference<Throwable> failure = new AtomicReference<>();
		AtomicBoolean interruptRestored = new AtomicBoolean();
		Thread waiter = new Thread(() -> {
			try {
				encoder.encode("password");
			}
			catch (IllegalStateException ex) {
				failure.set(ex);
				interruptRestored.set(Thread.currentThread().isInterrupted());
			}
		});
		waiter.start();
		awaitWaiting(waiter);
		waiter.interrupt();
		waiter.join(TimeUnit.SECONDS.toMillis(5));
		assertThat(waiter.isAlive()).isFalse();
		assertThat(failure.get()).isInstanceOf(IllegalStateException.class)
			.hasMessage("Interrupted while waiting to perform Argon2 hashing");
		assertThat(interruptRestored).isTrue();
		encoder.release.countDown();
		holder.join(TimeUnit.SECONDS.toMillis(5));
		assertThat(holder.isAlive()).isFalse();
		ExecutorService executor = Executors.newSingleThreadExecutor();
		try {
			Future<String> encoded = executor.submit(() -> encoder.encode("password"));
			assertThat(encoded.get(5, TimeUnit.SECONDS)).isNotBlank();
		}
		finally {
			executor.shutdownNow();
		}
	}

	private void assertConcurrencyLimit(ThrowingEncoderCall call) throws Exception {
		int limit = 2;
		int threads = 6;
		BlockingArgon2PasswordEncoder encoder = new BlockingArgon2PasswordEncoder(limit);
		ExecutorService pool = Executors.newFixedThreadPool(threads);
		List<Thread> workers = Collections.synchronizedList(new ArrayList<>());
		CountDownLatch started = new CountDownLatch(threads);
		try {
			for (int i = 0; i < threads; i++) {
				pool.submit(() -> {
					workers.add(Thread.currentThread());
					started.countDown();
					call.run(encoder);
				});
			}
			assertThat(started.await(5, TimeUnit.SECONDS)).isTrue();
			assertThat(encoder.entered.await(5, TimeUnit.SECONDS)).isTrue();
			awaitBlockedWorkers(workers, threads - limit);
			assertThat(encoder.inFlight.get()).isEqualTo(limit);
			assertThat(encoder.peak.get()).isEqualTo(limit);
			encoder.release.countDown();
			pool.shutdown();
			assertThat(pool.awaitTermination(10, TimeUnit.SECONDS)).isTrue();
			assertThat(encoder.peak.get()).isLessThanOrEqualTo(limit);
			assertThat(encoder.inFlight.get()).isZero();
		}
		finally {
			encoder.release.countDown();
			pool.shutdownNow();
		}
	}

	private static void awaitBlockedWorkers(List<Thread> workers, int blocked) throws InterruptedException {
		long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
		while (System.nanoTime() < deadline) {
			int waiting = 0;
			synchronized (workers) {
				for (Thread worker : workers) {
					if (worker.getState() == Thread.State.WAITING) {
						waiting++;
					}
				}
			}
			if (waiting >= blocked) {
				return;
			}
			Thread.sleep(10);
		}
		throw new AssertionError("Timed out waiting for " + blocked + " threads to block on the concurrency limit");
	}

	private void injectPredictableSaltGen() throws Exception {
		byte[] bytes = new byte[16];
		Arrays.fill(bytes, (byte) 0x41);
		Mockito.when(this.keyGeneratorMock.generateKey()).thenReturn(bytes);
		// we can't use the @InjectMock-annotation because the salt-generator is set in
		// the constructor
		// and Mockito will only inject mocks if they are null
		Field saltGen = getEncoder().getClass().getDeclaredField("saltGenerator");
		saltGen.setAccessible(true);
		saltGen.set(getEncoder(), this.keyGeneratorMock);
		saltGen.setAccessible(false);
	}

	private static void awaitWaiting(Thread thread) throws InterruptedException {
		long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
		while (System.nanoTime() < deadline) {
			if (thread.getState() == Thread.State.WAITING) {
				return;
			}
			Thread.sleep(10);
		}
		throw new AssertionError("Timed out waiting for thread to block on the concurrency limit");
	}

	@FunctionalInterface
	private interface ThrowingEncoderCall {

		void run(Argon2PasswordEncoder encoder);

	}

	private static final class BlockingArgon2PasswordEncoder extends Argon2PasswordEncoder {

		private final AtomicInteger inFlight = new AtomicInteger();

		private final AtomicInteger peak = new AtomicInteger();

		private final CountDownLatch entered;

		private final CountDownLatch release = new CountDownLatch(1);

		private BlockingArgon2PasswordEncoder(int concurrencyLimit) {
			super(16, 32, 1, 32, 1, concurrencyLimit);
			this.entered = new CountDownLatch(concurrencyLimit);
		}

		@Override
		void generateBytes(String rawPassword, Argon2Parameters params, byte[] hash) {
			int current = this.inFlight.incrementAndGet();
			this.peak.accumulateAndGet(current, Math::max);
			this.entered.countDown();
			try {
				if (!this.release.await(10, TimeUnit.SECONDS)) {
					throw new IllegalStateException("timed out waiting to release Argon2 computation");
				}
				super.generateBytes(rawPassword, params, hash);
			}
			catch (InterruptedException ex) {
				Thread.currentThread().interrupt();
				throw new IllegalStateException(ex);
			}
			finally {
				this.inFlight.decrementAndGet();
			}
		}

	}

}
