/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.access.vote;

import java.util.Collection;

import org.springframework.security.access.AccessDecisionVoter;
import org.springframework.security.access.ConfigAttribute;
import org.springframework.security.core.Authentication;

/**
 * Implementation of an {@link AccessDecisionVoter} for unit testing.
 * <p>
 * If the {@link ConfigAttribute#getAttribute()} has a value of
 * <code>DENY_AGAIN_FOR_SURE</code>, the voter will vote to deny access.
 * <p>
 * All comparisons are case sensitive.
 *
 * @author Ben Alex
 */
@SuppressWarnings("deprecation")
public class DenyAgainVoter implements AccessDecisionVoter<Object> {

	@Override
	public boolean supports(ConfigAttribute attribute) {
		return "DENY_AGAIN_FOR_SURE".equals(attribute.getAttribute());
	}

	@Override
	public boolean supports(Class<?> clazz) {
		return true;
	}

	@Override
	public int vote(Authentication authentication, Object object, Collection<ConfigAttribute> attributes) {
		for (ConfigAttribute attribute : attributes) {
			if (this.supports(attribute)) {
				return ACCESS_DENIED;
			}
		}
		return ACCESS_ABSTAIN;
	}

}
