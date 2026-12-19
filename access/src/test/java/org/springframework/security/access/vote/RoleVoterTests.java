/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.access.vote;

import org.junit.jupiter.api.Test;

import org.springframework.security.access.AccessDecisionVoter;
import org.springframework.security.access.SecurityConfig;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.core.Authentication;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * @author Luke Taylor
 */
@SuppressWarnings("deprecation")
public class RoleVoterTests {

	@Test
	public void oneMatchingAttributeGrantsAccess() {
		RoleVoter voter = new RoleVoter();
		voter.setRolePrefix("");
		Authentication userAB = new TestingAuthenticationToken("user", "pass", "A", "B");
		// Vote on attribute list that has two attributes A and C (i.e. only one matching)
		assertThat(voter.vote(userAB, this, SecurityConfig.createList("A", "C")))
			.isEqualTo(AccessDecisionVoter.ACCESS_GRANTED);
	}

	// SEC-3128
	@Test
	public void nullAuthenticationDenies() {
		RoleVoter voter = new RoleVoter();
		voter.setRolePrefix("");
		Authentication notAuthenitcated = null;
		assertThat(voter.vote(notAuthenitcated, this, SecurityConfig.createList("A")))
			.isEqualTo(AccessDecisionVoter.ACCESS_DENIED);
	}

}
