/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.authorization.method;

import org.junit.jupiter.api.Test;
import org.junit.platform.commons.util.ReflectionUtils;

import org.springframework.expression.Expression;
import org.springframework.expression.ExpressionParser;
import org.springframework.security.access.expression.method.DefaultMethodSecurityExpressionHandler;
import org.springframework.security.authentication.TestAuthentication;
import org.springframework.security.authorization.AuthorizationResult;
import org.springframework.security.util.SimpleMethodInvocation;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

class MethodExpressionAuthorizationManagerTests {

	@Test
	void instantiateWhenExpressionStringNullThenIllegalArgumentException() {
		assertThatIllegalArgumentException().isThrownBy(() -> new MethodExpressionAuthorizationManager(null))
			.withMessage("expressionString cannot be empty");
	}

	@Test
	void instantiateWhenExpressionStringEmptyThenIllegalArgumentException() {
		assertThatIllegalArgumentException().isThrownBy(() -> new MethodExpressionAuthorizationManager(""))
			.withMessage("expressionString cannot be empty");
	}

	@Test
	void instantiateWhenExpressionStringBlankThenIllegalArgumentException() {
		assertThatIllegalArgumentException().isThrownBy(() -> new MethodExpressionAuthorizationManager(" "))
			.withMessage("expressionString cannot be empty");
	}

	@Test
	void instantiateWhenExpressionHandlerNotSetThenDefaultUsed() {
		MethodExpressionAuthorizationManager manager = new MethodExpressionAuthorizationManager("hasRole('ADMIN')");
		assertThat(manager).extracting("expressionHandler").isInstanceOf(DefaultMethodSecurityExpressionHandler.class);
	}

	@Test
	void setExpressionHandlerWhenNullThenIllegalArgumentException() {
		MethodExpressionAuthorizationManager manager = new MethodExpressionAuthorizationManager("hasRole('ADMIN')");
		assertThatIllegalArgumentException().isThrownBy(() -> manager.setExpressionHandler(null))
			.withMessage("expressionHandler cannot be null");
	}

	@Test
	void setExpressionHandlerWhenNotNullThenVerifyExpressionHandler() {
		String expressionString = "hasRole('ADMIN')";
		MethodExpressionAuthorizationManager manager = new MethodExpressionAuthorizationManager(expressionString);
		DefaultMethodSecurityExpressionHandler expressionHandler = new DefaultMethodSecurityExpressionHandler();
		ExpressionParser mockExpressionParser = mock(ExpressionParser.class);
		Expression mockExpression = mock(Expression.class);
		given(mockExpressionParser.parseExpression(expressionString)).willReturn(mockExpression);
		expressionHandler.setExpressionParser(mockExpressionParser);
		manager.setExpressionHandler(expressionHandler);
		assertThat(manager).extracting("expressionHandler").isEqualTo(expressionHandler);
		assertThat(manager).extracting("expression").isEqualTo(mockExpression);
		verify(mockExpressionParser).parseExpression(expressionString);
	}

	@Test
	void checkWhenExpressionHasRoleAdminConfiguredAndRoleAdminThenGrantedDecision() {
		MethodExpressionAuthorizationManager manager = new MethodExpressionAuthorizationManager("hasRole('ADMIN')");
		AuthorizationResult decision = manager.authorize(TestAuthentication::authenticatedAdmin,
				new SimpleMethodInvocation(new Object(),
						ReflectionUtils.getRequiredMethod(BusinessService.class, "someAdminMethod")));
		assertThat(decision).isNotNull();
		assertThat(decision.isGranted()).isTrue();
	}

	@Test
	void checkWhenExpressionHasRoleAdminConfiguredAndRoleUserThenDeniedDecision() {
		MethodExpressionAuthorizationManager manager = new MethodExpressionAuthorizationManager("hasRole('ADMIN')");
		AuthorizationResult decision = manager.authorize(TestAuthentication::authenticatedUser,
				new SimpleMethodInvocation(new Object(),
						ReflectionUtils.getRequiredMethod(BusinessService.class, "someAdminMethod")));
		assertThat(decision).isNotNull();
		assertThat(decision.isGranted()).isFalse();
	}

}
