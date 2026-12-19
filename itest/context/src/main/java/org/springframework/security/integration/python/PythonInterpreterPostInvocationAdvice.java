/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.integration.python;

import org.aopalliance.intercept.MethodInvocation;

import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.access.prepost.PostInvocationAttribute;
import org.springframework.security.access.prepost.PostInvocationAuthorizationAdvice;
import org.springframework.security.core.Authentication;

public class PythonInterpreterPostInvocationAdvice implements PostInvocationAuthorizationAdvice {

	@Override
	public Object after(Authentication authentication, MethodInvocation mi, PostInvocationAttribute pia,
			Object returnedObject) throws AccessDeniedException {
		return returnedObject;
	}

}
