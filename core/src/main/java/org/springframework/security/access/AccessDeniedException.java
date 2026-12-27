/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.access;

import java.io.Serial;

import org.jspecify.annotations.Nullable;

import org.springframework.context.support.MessageSourceAccessor;
import org.springframework.security.core.SpringSecurityMessageSource;

/**
 * Thrown if an {@link org.springframework.security.core.Authentication Authentication}
 * object does not hold a required authority.
 *
 * @author Ben Alex
 */
public class AccessDeniedException extends RuntimeException {

	@Serial
	private static final long serialVersionUID = 6395817500121599533L;

	private static final MessageSourceAccessor messages = SpringSecurityMessageSource.getAccessor();

	private final @Nullable String messageKey;

	/**
	 * Constructs an <code>AccessDeniedException</code> with the specified message.
	 * @param msg the detail message
	 */
	public AccessDeniedException(String msg) {
		this(null, msg);
	}

	/**
	 * Constructs an <code>AccessDeniedException</code> with the specified message and
	 * root cause.
	 * @param msg the detail message
	 * @param cause root cause
	 */
	public AccessDeniedException(String msg, Throwable cause) {
		this(null, msg, cause);
	}

	/**
	 * Constructs an <code>AccessDeniedException</code> with the specified message key and
	 * default message.
	 * @param messageKey the message key for localization
	 * @param msg the detail message
	 */
	public AccessDeniedException(@Nullable String messageKey, String msg) {
		super(msg);
		this.messageKey = messageKey;
	}

	/**
	 * Constructs an <code>AccessDeniedException</code> with the specified message key,
	 * default message, and root cause.
	 * @param messageKey the message key for localization
	 * @param msg the detail message
	 * @param cause root cause
	 */
	public AccessDeniedException(@Nullable String messageKey, String msg, Throwable cause) {
		super(msg, cause);
		this.messageKey = messageKey;
	}

	@Override
	public @Nullable String getLocalizedMessage() {
		if (this.messageKey != null) {
			String defaultMessage = getMessage();
			return messages.getMessage(this.messageKey, (defaultMessage != null) ? defaultMessage : this.messageKey);
		}
		return super.getLocalizedMessage();
	}

}
