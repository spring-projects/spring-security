/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.docs.servlet.authentication.customizegeneratetokenrequest;

import org.springframework.context.annotation.Bean;
import org.springframework.security.authentication.ott.GenerateOneTimeTokenRequest;
import org.springframework.security.web.authentication.ott.DefaultGenerateOneTimeTokenRequestResolver;
import org.springframework.security.web.authentication.ott.GenerateOneTimeTokenRequestResolver;

import java.time.Duration;

public class SecurityConfig {

	// tag::config[]
	@Bean
	GenerateOneTimeTokenRequestResolver generateOneTimeTokenRequestResolver() {
		DefaultGenerateOneTimeTokenRequestResolver delegate = new DefaultGenerateOneTimeTokenRequestResolver();
		return (request) -> {
			GenerateOneTimeTokenRequest generate = delegate.resolve(request);
			return new GenerateOneTimeTokenRequest(generate.getUsername(), Duration.ofMinutes(10));
		};
	}
	// end::config[]

}