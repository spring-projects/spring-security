/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.config.annotation.method.configuration;

import org.aopalliance.intercept.MethodInvocation;

import org.springframework.security.access.prepost.PostAuthorize;
import org.springframework.security.authorization.AuthorizationResult;
import org.springframework.security.authorization.method.HandleAuthorizationDenied;
import org.springframework.security.authorization.method.MethodAuthorizationDeniedHandler;
import org.springframework.security.authorization.method.MethodInvocationResult;

public class UserRecordWithEmailProtected {

	private final String name;

	private final String email;

	public UserRecordWithEmailProtected(String name, String email) {
		this.name = name;
		this.email = email;
	}

	public String name() {
		return this.name;
	}

	@PostAuthorize("hasRole('ADMIN')")
	@HandleAuthorizationDenied(handlerClass = EmailMaskingPostProcessor.class)
	public String email() {
		return this.email;
	}

	public static class EmailMaskingPostProcessor implements MethodAuthorizationDeniedHandler {

		@Override
		public Object handleDeniedInvocation(MethodInvocation methodInvocation,
				AuthorizationResult authorizationResult) {
			return "***";
		}

		@Override
		public Object handleDeniedInvocationResult(MethodInvocationResult methodInvocationResult,
				AuthorizationResult authorizationResult) {
			String email = (String) methodInvocationResult.getResult();
			return email.replaceAll("(^[^@]{3}|(?!^)\\G)[^@]", "$1*");
		}

	}

}
