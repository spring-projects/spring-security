/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.access;

import java.util.function.Supplier;

import org.jspecify.annotations.Nullable;

import org.springframework.security.authorization.AuthorizationDecision;
import org.springframework.security.authorization.AuthorizationManager;
import org.springframework.security.authorization.AuthorizationResult;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.access.intercept.RequestAuthorizationContext;
import org.springframework.security.web.util.matcher.IpAddressMatcher;
import org.springframework.util.Assert;

/**
 * A {@link AuthorizationManager}, that determines if the current request contains the
 * specified address or range of addresses.
 *
 * @author brunodmartins
 * @since 6.3
 */
public final class IpAddressAuthorizationManager implements AuthorizationManager<RequestAuthorizationContext> {

	private final IpAddressMatcher ipAddressMatcher;

	IpAddressAuthorizationManager(String ipAddress) {
		this.ipAddressMatcher = new IpAddressMatcher(ipAddress);
	}

	/**
	 * Creates an instance of {@link IpAddressAuthorizationManager} with the provided IP
	 * address.
	 * @param ipAddress the address or range of addresses from which the request must
	 * @return the new instance
	 */
	public static IpAddressAuthorizationManager hasIpAddress(String ipAddress) {
		Assert.notNull(ipAddress, "ipAddress cannot be null");
		return new IpAddressAuthorizationManager(ipAddress);
	}

	@Override
	public AuthorizationResult authorize(Supplier<? extends @Nullable Authentication> authentication,
			RequestAuthorizationContext requestAuthorizationContext) {
		return new AuthorizationDecision(
				this.ipAddressMatcher.matcher(requestAuthorizationContext.getRequest()).isMatch());
	}

}
