/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.docs.servlet.integrations.customauthorization;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.messaging.Message;
import org.springframework.security.authorization.AuthorizationManager;
import org.springframework.security.messaging.access.intercept.MessageMatcherDelegatingAuthorizationManager;

import static org.springframework.messaging.simp.SimpMessageType.MESSAGE;
import static org.springframework.messaging.simp.SimpMessageType.SUBSCRIBE;

// tag::snippet[]
@Configuration
public class AdvancedWebSocketSecurityConfig {

	@Bean
	public AuthorizationManager<Message<?>> messageAuthorizationManager(MessageMatcherDelegatingAuthorizationManager.Builder messages) {
		messages
			.nullDestMatcher().authenticated() // <1>
			.simpSubscribeDestMatchers("/user/queue/errors").permitAll() // <2>
			.simpDestMatchers("/app/**").hasRole("USER") // <3>
			.simpSubscribeDestMatchers("/user/**", "/topic/friends/*").hasRole("USER") // <4>
			.simpTypeMatchers(MESSAGE, SUBSCRIBE).denyAll() // <5>
			.anyMessage().denyAll(); // <6>

		return messages.build();
	}

}
// end::snippet[]