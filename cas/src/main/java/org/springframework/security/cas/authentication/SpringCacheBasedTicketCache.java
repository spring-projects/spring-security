/*
 * Copyright 2004-present the original author or authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package org.springframework.security.cas.authentication;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;

import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import org.jspecify.annotations.Nullable;

import org.springframework.cache.Cache;
import org.springframework.core.log.LogMessage;
import org.springframework.util.Assert;

/**
 * Caches tickets using a Spring IoC defined {@link Cache}.
 *
 * @author Marten Deinum
 * @since 3.2
 *
 */
public class SpringCacheBasedTicketCache implements StatelessTicketCache {

	private final Log logger = LogFactory.getLog(getClass());

	private final Cache cache;

	public SpringCacheBasedTicketCache(Cache cache) {
		Assert.notNull(cache, "cache mandatory");
		this.cache = cache;
	}

	@Override
	public @Nullable CasAuthenticationToken getByTicketId(final String serviceTicket) {
		final Cache.ValueWrapper element = (serviceTicket != null) ? this.cache.get(serviceTicket) : null;
		this.logger.trace(LogMessage.of(() -> ((element != null) ? "Found" : "Did not find")
				+ " cached authentication for " + describe(serviceTicket)));
		return (element != null) ? (CasAuthenticationToken) element.get() : null;
	}

	@Override
	public void putTicketInCache(final CasAuthenticationToken token) {
		String key = token.getCredentials().toString();
		this.logger.debug(LogMessage.format("Caching authentication for %s", describe(key)));
		this.cache.put(key, token);
	}

	@Override
	public void removeTicketFromCache(final CasAuthenticationToken token) {
		this.removeTicketFromCache(token.getCredentials().toString());
	}

	@Override
	public void removeTicketFromCache(final String serviceTicket) {
		this.logger.debug(LogMessage.format("Removing cached authentication for %s", describe(serviceTicket)));
		this.cache.evict(serviceTicket);
	}

	/**
	 * Describes a ticket for logging without revealing it. A cached ticket can be
	 * presented again to authenticate, and a presented ticket comes from the request
	 * before it has been validated, so the ticket itself is never logged. Instead, this
	 * returns the ticket type, if recognized, and the ticket's SHA-256 digest marked as
	 * {@code [HASHED]}, which allows log lines for the same ticket to be correlated
	 * without being mistaken for the ticket.
	 */
	private static String describe(@Nullable String ticket) {
		if (ticket == null) {
			return "null ticket";
		}
		String type = "ticket";
		if (ticket.startsWith("ST-")) {
			type = "service ticket";
		}
		else if (ticket.startsWith("PT-")) {
			type = "proxy ticket";
		}
		try {
			byte[] digest = MessageDigest.getInstance("SHA-256").digest(ticket.getBytes(StandardCharsets.UTF_8));
			return type + " '[HASHED] " + HexFormat.of().formatHex(digest) + "'";
		}
		catch (NoSuchAlgorithmException ex) {
			throw new IllegalStateException(ex);
		}
	}

}
