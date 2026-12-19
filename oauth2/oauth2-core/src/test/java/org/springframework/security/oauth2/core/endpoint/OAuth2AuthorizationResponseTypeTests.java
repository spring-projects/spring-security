/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.core.endpoint;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests for {@link OAuth2AuthorizationResponseType}.
 *
 * @author Joe Grandja
 */
public class OAuth2AuthorizationResponseTypeTests {

	@Test
	public void getValueWhenResponseTypeCodeThenReturnCode() {
		assertThat(OAuth2AuthorizationResponseType.CODE.getValue()).isEqualTo("code");
	}

}
