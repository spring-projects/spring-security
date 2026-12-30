/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.util.matcher;

import java.net.InetAddress;

import org.jspecify.annotations.Nullable;

/**
 * Matches an {@link InetAddress}.
 *
 * @author Rossen Stoyanchev
 * @author Rob Winch
 * @since 7.1
 */
@FunctionalInterface
public interface InetAddressMatcher {

	/**
	 * Whether the given address matches.
	 * @param address the {@link InetAddress} to check (may be {@code null})
	 * @return {@code true} if the address matches, {@code false} otherwise
	 */
	boolean matches(@Nullable InetAddress address);

	/**
	 * Whether the given address string matches.
	 * @param address the IP address string to check (may be {@code null})
	 * @return {@code true} if the address matches, {@code false} otherwise
	 */
	default boolean matches(@Nullable String address) {
		return (address != null) ? matches(InetAddressParser.parseAddress(address)) : false;
	}

}
