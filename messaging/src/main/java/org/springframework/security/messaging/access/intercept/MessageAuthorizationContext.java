/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.messaging.access.intercept;

import java.util.Collections;
import java.util.Map;

import jakarta.servlet.http.HttpServletRequest;

import org.springframework.messaging.Message;

/**
 * An {@link Message} authorization context.
 *
 * @author Josh Cummings
 * @since 5.8
 */
public final class MessageAuthorizationContext<T> {

	private final Message<T> message;

	private final Map<String, String> variables;

	/**
	 * Creates an instance.
	 * @param message the {@link HttpServletRequest} to use
	 */
	public MessageAuthorizationContext(Message<T> message) {
		this(message, Collections.emptyMap());
	}

	/**
	 * Creates an instance.
	 * @param message the {@link HttpServletRequest} to use
	 * @param variables a map containing key-value pairs representing extracted variable
	 * names and variable values
	 */
	public MessageAuthorizationContext(Message<T> message, Map<String, String> variables) {
		this.message = message;
		this.variables = variables;
	}

	/**
	 * Returns the {@link HttpServletRequest}.
	 * @return the {@link HttpServletRequest} to use
	 */
	public Message<T> getMessage() {
		return this.message;
	}

	/**
	 * Returns the extracted variable values where the key is the variable name and the
	 * value is the variable value.
	 * @return a map containing key-value pairs representing extracted variable names and
	 * variable values
	 */
	public Map<String, String> getVariables() {
		return this.variables;
	}

}
