/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.docs.reactive.authentication.customizegeneratetokenrequest;

import java.time.Duration;
import org.springframework.context.annotation.Bean;
import org.springframework.security.web.server.authentication.ott.DefaultServerGenerateOneTimeTokenRequestResolver;
import org.springframework.security.web.server.authentication.ott.ServerGenerateOneTimeTokenRequestResolver;

public class SecurityConfig {

	// tag::config[]
	@Bean
  ServerGenerateOneTimeTokenRequestResolver generateOneTimeTokenRequestResolver() {
		DefaultServerGenerateOneTimeTokenRequestResolver resolver = new DefaultServerGenerateOneTimeTokenRequestResolver();
		resolver.setExpiresIn(Duration.ofMinutes(10));
		return resolver;
	}
	// end::config[]

}