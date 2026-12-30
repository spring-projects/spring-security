/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.core;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

/**
 * Tests for {@link AuthorizationGrantType}.
 *
 * @author Joe Grandja
 */
public class AuthorizationGrantTypeTests {

	@Test
	public void constructorWhenValueIsNullThenThrowIllegalArgumentException() {
		assertThatIllegalArgumentException().isThrownBy(() -> new AuthorizationGrantType(null));
	}

	@Test
	public void getValueWhenAuthorizationCodeGrantTypeThenReturnAuthorizationCode() {
		assertThat(AuthorizationGrantType.AUTHORIZATION_CODE.getValue()).isEqualTo("authorization_code");
	}

	@Test
	public void getValueWhenRefreshTokenGrantTypeThenReturnRefreshToken() {
		assertThat(AuthorizationGrantType.REFRESH_TOKEN.getValue()).isEqualTo("refresh_token");
	}

	@Test
	public void getValueWhenJwtBearerGrantTypeThenReturnJwtBearer() {
		assertThat(AuthorizationGrantType.JWT_BEARER.getValue())
			.isEqualTo("urn:ietf:params:oauth:grant-type:jwt-bearer");
	}

}
