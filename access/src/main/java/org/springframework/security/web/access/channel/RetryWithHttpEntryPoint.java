/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.access.channel;

import org.jspecify.annotations.Nullable;

import org.springframework.security.web.PortMapper;

/**
 * Commences an insecure channel by retrying the original request using HTTP.
 * <p>
 * This entry point should suffice in most circumstances. However, it is not intended to
 * properly handle HTTP POSTs or other usage where a standard redirect would cause an
 * issue.
 *
 * @author Ben Alex
 * @deprecated please use
 * {@link org.springframework.security.web.transport.HttpsRedirectFilter} and its
 * associated {@link PortMapper}
 */
@Deprecated(since = "6.5")
public class RetryWithHttpEntryPoint extends AbstractRetryEntryPoint {

	public RetryWithHttpEntryPoint() {
		super("http://", 80);
	}

	@Override
	protected @Nullable Integer getMappedPort(Integer mapFromPort) {
		return getPortMapper().lookupHttpPort(mapFromPort);
	}

}
