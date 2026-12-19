/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.jackson2;

import java.io.IOException;
import java.time.Instant;

import com.fasterxml.jackson.core.JsonProcessingException;
import org.json.JSONException;
import org.junit.jupiter.api.Test;
import org.skyscreamer.jsonassert.JSONAssert;

import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.FactorGrantedAuthority;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * @author Rob Winch
 * @since 7.0
 */
class FactorGrantedAuthorityMixinTests extends AbstractMixinTests {

	// @formatter:off
	public static final String AUTHORITY_JSON = "{\"@class\": \"org.springframework.security.core.authority.FactorGrantedAuthority\", \"authority\": \"FACTOR_PASSWORD\", \"issuedAt\": 1759177143.043000000 }";

	private Instant issuedAt = Instant.ofEpochMilli(1759177143043L);

	// @formatter:on

	@Test
	void serializeSimpleGrantedAuthorityTest() throws JsonProcessingException, JSONException {
		GrantedAuthority authority = FactorGrantedAuthority.withAuthority("FACTOR_PASSWORD")
			.issuedAt(this.issuedAt)
			.build();
		String serializeJson = this.mapper.writeValueAsString(authority);
		JSONAssert.assertEquals(AUTHORITY_JSON, serializeJson, true);
	}

	@Test
	void deserializeGrantedAuthorityTest() throws IOException {
		FactorGrantedAuthority authority = (FactorGrantedAuthority) this.mapper.readValue(AUTHORITY_JSON, Object.class);
		assertThat(authority).isNotNull();
		assertThat(authority.getAuthority()).isEqualTo("FACTOR_PASSWORD");
		assertThat(authority.getIssuedAt()).isEqualTo(this.issuedAt);
	}

}
