/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.server.firewall;

import java.io.Serial;

/**
 * Thrown when a {@link org.springframework.web.server.ServerWebExchange} is rejected.
 *
 * @author Rob Winch
 * @since 6.4
 */
public class ServerExchangeRejectedException extends RuntimeException {

	@Serial
	private static final long serialVersionUID = 904984955691607748L;

	public ServerExchangeRejectedException(String message) {
		super(message);
	}

}
