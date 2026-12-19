/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.authentication.ott;

import java.io.IOException;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.jackson2.SecurityJackson2Modules;

import static org.assertj.core.api.Assertions.assertThat;

class OneTimeTokenAuthenticationTokenTests {

	// gh-18095
	@Test
	@SuppressWarnings("removal")
	void shouldBeAbleToDeserializeFromJsonWithDefaultTypingActivated() throws IOException {
		ObjectMapper mapper = new ObjectMapper();
		mapper.registerModules(SecurityJackson2Modules.getModules(getClass().getClassLoader()));
		OneTimeTokenAuthenticationToken oneTimeTokenAuthenticationToken = new OneTimeTokenAuthenticationToken(
				"principal", AuthorityUtils.createAuthorityList("ROLE_USER"));
		byte[] serialized = mapper.writeValueAsBytes(oneTimeTokenAuthenticationToken);
		OneTimeTokenAuthenticationToken deserialized = mapper.readValue(serialized,
				OneTimeTokenAuthenticationToken.class);
		assertThat(deserialized.getPrincipal()).isEqualTo(oneTimeTokenAuthenticationToken.getPrincipal());
		assertThat(deserialized.getAuthorities()).extracting(GrantedAuthority::getAuthority).contains("ROLE_USER");
	}

}
