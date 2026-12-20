/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.authentication.ott;

import java.io.IOException;
import java.util.Set;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.json.JsonMapper;

import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.jackson.SecurityJacksonModules;
import org.springframework.security.jackson2.SecurityJackson2Modules;

import static org.assertj.core.api.Assertions.assertThat;

class OneTimeTokenAuthenticationTests {

	@Test
	void toBuilderWhenApplyThenCopies() {
		OneTimeTokenAuthentication factorOne = new OneTimeTokenAuthentication("alice",
				AuthorityUtils.createAuthorityList("FACTOR_ONE"));
		OneTimeTokenAuthentication factorTwo = new OneTimeTokenAuthentication("bob",
				AuthorityUtils.createAuthorityList("FACTOR_TWO"));
		OneTimeTokenAuthentication result = factorOne.toBuilder()
			.authorities((a) -> a.addAll(factorTwo.getAuthorities()))
			.principal(factorTwo.getPrincipal())
			.build();
		Set<String> authorities = AuthorityUtils.authorityListToSet(result.getAuthorities());
		assertThat(result.getPrincipal()).isSameAs(factorTwo.getPrincipal());
		assertThat(authorities).containsExactlyInAnyOrder("FACTOR_ONE", "FACTOR_TWO");
	}

	// gh-18095
	@Test
	void shouldBeAbleToDeserializeFromJsonWithDefaultTypingActivated() {
		JsonMapper mapper = JsonMapper.builder()
			.addModules(SecurityJacksonModules.getModules(getClass().getClassLoader()))
			.build();
		OneTimeTokenAuthentication oneTimeTokenAuthentication = new OneTimeTokenAuthentication("principal",
				AuthorityUtils.createAuthorityList("ROLE_USER"));
		byte[] serialized = mapper.writeValueAsBytes(oneTimeTokenAuthentication);
		OneTimeTokenAuthentication deserialized = mapper.readValue(serialized, OneTimeTokenAuthentication.class);
		assertThat(deserialized.getPrincipal()).isEqualTo(oneTimeTokenAuthentication.getPrincipal());
		assertThat(deserialized.getAuthorities()).extracting(GrantedAuthority::getAuthority).contains("ROLE_USER");
	}

	// gh-19963
	@Test
	@SuppressWarnings("removal")
	void shouldBeAbleToDeserializeFromJackson2JsonWithDefaultTypingActivated() throws IOException {
		ObjectMapper mapper = new ObjectMapper();
		mapper.registerModules(SecurityJackson2Modules.getModules(getClass().getClassLoader()));
		OneTimeTokenAuthentication oneTimeTokenAuthentication = new OneTimeTokenAuthentication("principal",
				AuthorityUtils.createAuthorityList("ROLE_USER"));
		byte[] serialized = mapper.writeValueAsBytes(oneTimeTokenAuthentication);
		OneTimeTokenAuthentication deserialized = mapper.readValue(serialized, OneTimeTokenAuthentication.class);
		assertThat(deserialized.getPrincipal()).isEqualTo(oneTimeTokenAuthentication.getPrincipal());
		assertThat(deserialized.getAuthorities()).extracting(GrantedAuthority::getAuthority)
			.containsExactly("ROLE_USER");
		assertThat(deserialized.isAuthenticated()).isTrue();
	}

}
