/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.access.expression.method;

import java.lang.reflect.Method;

import org.aopalliance.intercept.MethodInvocation;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import org.springframework.core.ParameterNameDiscoverer;
import org.springframework.security.core.Authentication;
import org.springframework.util.ReflectionUtils;

import static org.mockito.Mockito.doReturn;

/**
 * @author shabarijonnalagadda
 *
 */
@ExtendWith(MockitoExtension.class)
public class MethodSecurityEvaluationContextTests {

	@Mock
	private ParameterNameDiscoverer paramNameDiscoverer;

	@Mock
	private Authentication authentication;

	@Mock
	private MethodInvocation methodInvocation;

	@Test
	public void lookupVariableWhenParameterNameNullThenNotSet() {
		Class<String> type = String.class;
		Method method = ReflectionUtils.findMethod(String.class, "contains", CharSequence.class);
		doReturn(new String[] { null }).when(this.paramNameDiscoverer).getParameterNames(method);
		doReturn(new Object[] { null }).when(this.methodInvocation).getArguments();
		doReturn(type).when(this.methodInvocation).getThis();
		doReturn(method).when(this.methodInvocation).getMethod();
		NotNullVariableMethodSecurityEvaluationContext context = new NotNullVariableMethodSecurityEvaluationContext(
				this.authentication, this.methodInvocation, this.paramNameDiscoverer);
		context.lookupVariable("testVariable");
	}

	private static class NotNullVariableMethodSecurityEvaluationContext extends MethodSecurityEvaluationContext {

		NotNullVariableMethodSecurityEvaluationContext(Authentication auth, MethodInvocation mi,
				ParameterNameDiscoverer parameterNameDiscoverer) {
			super(auth, mi, parameterNameDiscoverer);
		}

		@Override
		public void setVariable(String name, @Nullable Object value) {
			if (name == null) {
				throw new IllegalArgumentException("name should not be null");
			}
			else {
				super.setVariable(name, value);
			}
		}

	}

}
