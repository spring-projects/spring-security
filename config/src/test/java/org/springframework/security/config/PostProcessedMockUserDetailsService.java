/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.config;

import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;

public class PostProcessedMockUserDetailsService implements UserDetailsService {

	private String postProcessorWasHere;

	public PostProcessedMockUserDetailsService() {
		this.postProcessorWasHere = "Post processor hasn't been yet";
	}

	public String getPostProcessorWasHere() {
		return this.postProcessorWasHere;
	}

	public void setPostProcessorWasHere(String postProcessorWasHere) {
		this.postProcessorWasHere = postProcessorWasHere;
	}

	@Override
	public UserDetails loadUserByUsername(String username) {
		throw new UnsupportedOperationException("Not for actual use");
	}

}
