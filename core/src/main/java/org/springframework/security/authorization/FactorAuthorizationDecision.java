/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.authorization;

import java.io.Serial;
import java.util.Collections;
import java.util.List;

import org.springframework.util.Assert;

/**
 * An {@link AuthorizationResult} that contains {@link RequiredFactorError}.
 *
 * @author Rob Winch
 * @since 7.0
 */
public class FactorAuthorizationDecision implements AuthorizationResult {

	@Serial
	private static final long serialVersionUID = -245342816437885039L;

	private final List<RequiredFactorError> factorErrors;

	/**
	 * Creates a new instance.
	 * @param factorErrors the {@link RequiredFactorError}. If empty, {@link #isGranted()}
	 * returns true. Cannot be null or contain empty values.
	 */
	public FactorAuthorizationDecision(List<RequiredFactorError> factorErrors) {
		Assert.notNull(factorErrors, "factorErrors cannot be null");
		Assert.noNullElements(factorErrors, "factorErrors must not contain null elements");
		this.factorErrors = Collections.unmodifiableList(factorErrors);
	}

	/**
	 * The specified {@link RequiredFactorError}s.
	 * @return the errors. Cannot be null or contain null values.
	 */
	public List<RequiredFactorError> getFactorErrors() {
		return this.factorErrors;
	}

	/**
	 * Returns {@code getFactorErrors().isEmpty()}.
	 * @return
	 */
	@Override
	public boolean isGranted() {
		return this.factorErrors.isEmpty();
	}

}
