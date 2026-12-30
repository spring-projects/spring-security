/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.authorization;

import java.io.Serial;
import java.io.Serializable;
import java.util.Objects;

import org.jspecify.annotations.Nullable;

import org.springframework.security.core.authority.FactorGrantedAuthority;
import org.springframework.util.Assert;

/**
 * An error when the requirements of {@link RequiredFactor} are not met.
 *
 * @author Rob Winch
 * @since 7.0
 */
public class RequiredFactorError implements Serializable {

	@Serial
	private static final long serialVersionUID = 1946221547278528901L;

	private final RequiredFactor requiredFactor;

	private final Reason reason;

	RequiredFactorError(RequiredFactor requiredFactor, Reason reason) {
		Assert.notNull(requiredFactor, "RequiredFactor must not be null");
		Assert.notNull(reason, "Reason must not be null");
		if (reason == Reason.EXPIRED && requiredFactor.getValidDuration() == null) {
			throw new IllegalArgumentException(
					"If expired, RequiredFactor.getValidDuration() must not be null. Got " + requiredFactor);
		}
		this.requiredFactor = requiredFactor;
		this.reason = reason;
	}

	public RequiredFactor getRequiredFactor() {
		return this.requiredFactor;
	}

	/**
	 * True if not {@link #isMissing()} but was older than the
	 * {@link RequiredFactor#getValidDuration()}.
	 * @return true if expired, else false
	 */
	public boolean isExpired() {
		return this.reason == Reason.EXPIRED;
	}

	/**
	 * True if no {@link FactorGrantedAuthority#getAuthority()} on the
	 * {@link org.springframework.security.core.Authentication} matched
	 * {@link RequiredFactor#getAuthority()}.
	 * @return true if missing, else false.
	 */
	public boolean isMissing() {
		return this.reason == Reason.MISSING;
	}

	@Override
	public boolean equals(@Nullable Object o) {
		if (o == null || getClass() != o.getClass()) {
			return false;
		}
		RequiredFactorError that = (RequiredFactorError) o;
		return Objects.equals(this.requiredFactor, that.requiredFactor) && this.reason == that.reason;
	}

	@Override
	public int hashCode() {
		return Objects.hash(this.requiredFactor, this.reason);
	}

	@Override
	public String toString() {
		return "RequiredFactorError{" + "requiredFactor=" + this.requiredFactor + ", reason=" + this.reason + '}';
	}

	public static RequiredFactorError createMissing(RequiredFactor requiredFactor) {
		return new RequiredFactorError(requiredFactor, Reason.MISSING);
	}

	public static RequiredFactorError createExpired(RequiredFactor requiredFactor) {
		return new RequiredFactorError(requiredFactor, Reason.EXPIRED);
	}

	/**
	 * The reason that the error occurred.
	 *
	 * @author Rob Winch
	 * @since 7.0
	 */
	private enum Reason {

		/**
		 * The authority was missing.
		 * @see #isMissing()
		 */
		MISSING,
		/**
		 * The authority was considered expired.
		 * @see #isExpired()
		 */
		EXPIRED

	}

}
