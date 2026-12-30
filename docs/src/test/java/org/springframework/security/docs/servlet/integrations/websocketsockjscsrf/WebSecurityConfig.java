/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.docs.servlet.integrations.websocketsockjscsrf;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configurers.HeadersConfigurer;
import org.springframework.security.web.SecurityFilterChain;

// tag::snippet[]
@Configuration
@EnableWebSecurity
public class WebSecurityConfig {

	@Bean
	public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
		http
			.csrf((csrf) -> csrf
				// ignore our stomp endpoints since they are protected using Stomp headers
				.ignoringRequestMatchers("/chat/**")
			)
			.headers((headers) -> headers
				// allow same origin to frame our site to support iframe SockJS
				.frameOptions(HeadersConfigurer.FrameOptionsConfig::sameOrigin)
			)
			.authorizeHttpRequests((authorize) -> authorize
				/* @chomp:line // ... */.anyRequest().permitAll()
			)
		/* @chomp:line // ... */;
		return http.build();
	}

}
// end::snippet[]