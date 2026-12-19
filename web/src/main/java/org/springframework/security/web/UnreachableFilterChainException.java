/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web;

/**
 * Thrown if {@link SecurityFilterChain securityFilterChain} is not valid.
 *
 * @author Max Batischev
 * @since 6.5
 */
public class UnreachableFilterChainException extends IllegalArgumentException {

	private static final long serialVersionUID = 620L;

	private final SecurityFilterChain filterChain;

	private final SecurityFilterChain unreachableFilterChain;

	/**
	 * Constructs an <code>UnreachableFilterChainException</code> with the specified
	 * message.
	 * @param message the detail message
	 */
	public UnreachableFilterChainException(String message, SecurityFilterChain filterChain,
			SecurityFilterChain unreachableFilterChain) {
		super(message);
		this.filterChain = filterChain;
		this.unreachableFilterChain = unreachableFilterChain;
	}

	public SecurityFilterChain getFilterChain() {
		return this.filterChain;
	}

	public SecurityFilterChain getUnreachableFilterChain() {
		return this.unreachableFilterChain;
	}

}
