/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.config;

/**
 * A {@link Customizer} that allows invocation of code that throws a checked exception.
 *
 * @param <T> The type of input.
 */
@FunctionalInterface
public interface ThrowingCustomizer<T> extends Customizer<T> {

	/**
	 * Default {@link Customizer#customize(Object)} that wraps any thrown checked
	 * exceptions (by default in a {@link RuntimeException}).
	 * @param t the object to customize
	 */
	default void customize(T t) {
		try {
			customizeWithException(t);
		}
		catch (RuntimeException ex) {
			throw ex;
		}
		catch (Exception ex) {
			throw new RuntimeException(ex);
		}
	}

	/**
	 * Performs the customization on the given object, possibly throwing a checked
	 * exception.
	 * @param t the object to customize
	 * @throws Exception on error
	 */
	void customizeWithException(T t) throws Exception;

}
