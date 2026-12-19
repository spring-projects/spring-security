/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.access.annotation;

import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Test;

import org.springframework.security.access.AccessDecisionVoter;
import org.springframework.security.access.ConfigAttribute;
import org.springframework.security.access.SecurityConfig;
import org.springframework.security.authentication.TestingAuthenticationToken;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * @author Luke Taylor
 */
@SuppressWarnings("deprecation")
public class Jsr250VoterTests {

	// SEC-1443
	@Test
	public void supportsMultipleRolesCorrectly() {
		List<ConfigAttribute> attrs = new ArrayList<>();
		Jsr250Voter voter = new Jsr250Voter();
		attrs.add(new Jsr250SecurityConfig("A"));
		attrs.add(new Jsr250SecurityConfig("B"));
		attrs.add(new Jsr250SecurityConfig("C"));
		assertThat(voter.vote(new TestingAuthenticationToken("user", "pwd", "A"), new Object(), attrs))
			.isEqualTo(AccessDecisionVoter.ACCESS_GRANTED);
		assertThat(voter.vote(new TestingAuthenticationToken("user", "pwd", "B"), new Object(), attrs))
			.isEqualTo(AccessDecisionVoter.ACCESS_GRANTED);
		assertThat(voter.vote(new TestingAuthenticationToken("user", "pwd", "C"), new Object(), attrs))
			.isEqualTo(AccessDecisionVoter.ACCESS_GRANTED);
		assertThat(voter.vote(new TestingAuthenticationToken("user", "pwd", "NONE"), new Object(), attrs))
			.isEqualTo(AccessDecisionVoter.ACCESS_DENIED);
		assertThat(voter.vote(new TestingAuthenticationToken("user", "pwd", "A"), new Object(),
				SecurityConfig.createList("A", "B", "C")))
			.isEqualTo(AccessDecisionVoter.ACCESS_ABSTAIN);
	}

}
