/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.authentication.rememberme;

import java.util.Date;

import org.jspecify.annotations.Nullable;

/**
 * The abstraction used by {@link PersistentTokenBasedRememberMeServices} to store the
 * persistent login tokens for a user.
 *
 * @author Luke Taylor
 * @author Andrey Litvitski
 * @since 2.0
 * @see JdbcTokenRepositoryImpl
 * @see InMemoryTokenRepositoryImpl
 */
public interface PersistentTokenRepository {

	void createNewToken(PersistentRememberMeToken token);

	void updateToken(String series, String tokenValue, Date lastUsed);

	default void updateToken(PersistentRememberMeToken token) {
		this.updateToken(token.getSeries(), token.getTokenValue(), token.getDate());
	}

	@Nullable PersistentRememberMeToken getTokenForSeries(String seriesId);

	void removeUserTokens(String username);

}
