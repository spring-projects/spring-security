/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.rsocket.util.matcher;

/**
 * Associates a {@link PayloadExchangeMatcher} with an entry of a given type.
 *
 * @author Rob Winch
 */
public class PayloadExchangeMatcherEntry<T> {

	private final PayloadExchangeMatcher matcher;

	private final T entry;

	public PayloadExchangeMatcherEntry(PayloadExchangeMatcher matcher, T entry) {
		this.matcher = matcher;
		this.entry = entry;
	}

	public PayloadExchangeMatcher getMatcher() {
		return this.matcher;
	}

	public T getEntry() {
		return this.entry;
	}

}
