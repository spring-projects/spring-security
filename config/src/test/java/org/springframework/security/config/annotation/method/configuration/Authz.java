/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.config.annotation.method.configuration;

import org.aopalliance.intercept.MethodInvocation;
import reactor.core.publisher.Mono;

import org.springframework.security.authorization.AuthorizationDecision;
import org.springframework.security.authorization.AuthorizationManager;
import org.springframework.security.authorization.AuthorizationResult;
import org.springframework.security.authorization.ReactiveAuthorizationManager;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Component;

/**
 * @author Rob Winch
 * @author Evgeniy Cheban
 * @since 5.0
 */
@Component
public class Authz {

	public boolean check(boolean result) {
		return result;
	}

	public boolean check(long id) {
		return id % 2 == 0;
	}

	public Mono<Boolean> checkReactive(long id) {
		return Mono.defer(() -> Mono.just(id % 2 == 0));
	}

	public boolean check(Authentication authentication, String message) {
		return message != null && message.contains(authentication.getName());
	}

	public AuthorizationResult checkResult(boolean result) {
		return new AuthzResult(result);
	}

	public Mono<AuthorizationResult> checkReactiveResult(boolean result) {
		return Mono.just(checkResult(result));
	}

	public AuthorizationManager<MethodInvocation> checkManager(long id) {
		return (authentication, context) -> new AuthorizationDecision(check(id));
	}

	public ReactiveAuthorizationManager<MethodInvocation> checkReactiveManager(long id) {
		return (authentication, context) -> checkReactive(id).map(AuthorizationDecision::new);
	}

	@SuppressWarnings("serial")
	public static class AuthzResult extends AuthorizationDecision {

		public AuthzResult(boolean granted) {
			super(granted);
		}

	}

}
