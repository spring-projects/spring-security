/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.authentication;

import java.util.List;

import jakarta.servlet.http.HttpServletRequest;
import org.jspecify.annotations.Nullable;

import org.springframework.security.core.Authentication;
import org.springframework.util.Assert;

/**
 * A {@link AuthenticationConverter}, that iterates over multiple
 * {@link AuthenticationConverter}. The first non-null {@link Authentication} will be used
 * as a result.
 *
 * @author Max Batischev
 * @since 6.3
 */
public final class DelegatingAuthenticationConverter implements AuthenticationConverter {

	private final List<AuthenticationConverter> delegates;

	public DelegatingAuthenticationConverter(List<AuthenticationConverter> delegates) {
		Assert.notEmpty(delegates, "delegates cannot be null");
		this.delegates = List.copyOf(delegates);
	}

	public DelegatingAuthenticationConverter(AuthenticationConverter... delegates) {
		Assert.notEmpty(delegates, "delegates cannot be null");
		this.delegates = List.of(delegates);
	}

	@Override
	public @Nullable Authentication convert(HttpServletRequest request) {
		for (AuthenticationConverter delegate : this.delegates) {
			Authentication authentication = delegate.convert(request);
			if (authentication != null) {
				return authentication;
			}
		}
		return null;
	}

}
