/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.messaging.access.expression;

import org.junit.jupiter.api.Test;

import org.springframework.expression.Expression;
import org.springframework.expression.ExpressionParser;
import org.springframework.messaging.support.GenericMessage;
import org.springframework.security.access.expression.SecurityExpressionHandler;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.authorization.AuthorizationResult;
import org.springframework.security.messaging.access.intercept.MessageAuthorizationContext;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

/**
 * Tests for {@link MessageExpressionAuthorizationManager}.
 */
class MessageExpressionAuthorizationManagerTests {

	@Test
	void instantiateWhenExpressionStringNullThenIllegalArgumentException() {
		assertThatIllegalArgumentException().isThrownBy(() -> new MessageExpressionAuthorizationManager(null))
			.withMessage("expressionString cannot be empty");
	}

	@Test
	void instantiateWhenExpressionStringEmptyThenIllegalArgumentException() {
		assertThatIllegalArgumentException().isThrownBy(() -> new MessageExpressionAuthorizationManager(""))
			.withMessage("expressionString cannot be empty");
	}

	@Test
	void instantiateWhenExpressionStringBlankThenIllegalArgumentException() {
		assertThatIllegalArgumentException().isThrownBy(() -> new MessageExpressionAuthorizationManager(" "))
			.withMessage("expressionString cannot be empty");
	}

	@Test
	void withSecurityExpressionHandlerWhenNullThenIllegalArgumentException() {
		assertThatIllegalArgumentException()
			.isThrownBy(() -> MessageExpressionAuthorizationManager.withSecurityExpressionHandler(null))
			.withMessage("expressionHandler cannot be null");
	}

	@Test
	void instantiateWhenExpressionHandlerNotSetThenDefaultUsed() {
		MessageExpressionAuthorizationManager manager = new MessageExpressionAuthorizationManager("hasRole('ADMIN')");
		assertThat(manager).extracting("expressionHandler")
			.isInstanceOf(MessageAuthorizationContextSecurityExpressionHandler.class);
	}

	@Test
	void withSecurityExpressionHandlerWhenNotNullThenVerifyExpressionHandler() {
		String expressionString = "hasRole('ADMIN')";
		SecurityExpressionHandler<MessageAuthorizationContext<?>> expressionHandler = mock(
				SecurityExpressionHandler.class);
		ExpressionParser expressionParser = mock(ExpressionParser.class);
		Expression expression = mock(Expression.class);
		given(expressionHandler.getExpressionParser()).willReturn(expressionParser);
		given(expressionParser.parseExpression(expressionString)).willReturn(expression);
		MessageExpressionAuthorizationManager manager = MessageExpressionAuthorizationManager
			.withSecurityExpressionHandler(expressionHandler)
			.expression(expressionString);
		assertThat(manager).extracting("expressionHandler").isEqualTo(expressionHandler);
		assertThat(manager).extracting("expression").isEqualTo(expression);
		verify(expressionParser).parseExpression(expressionString);
	}

	@Test
	void authorizeWhenExpressionHasRoleAdminAndRoleAdminThenGrantedDecision() {
		MessageExpressionAuthorizationManager manager = new MessageExpressionAuthorizationManager("hasRole('ADMIN')");
		TestingAuthenticationToken authentication = new TestingAuthenticationToken("admin", "password", "ROLE_ADMIN");
		AuthorizationResult result = manager.authorize(() -> authentication,
				new MessageAuthorizationContext<>(new GenericMessage<>("message")));
		assertThat(result).isNotNull();
		assertThat(result.isGranted()).isTrue();
	}

	@Test
	void authorizeWhenExpressionHasRoleAdminAndRoleUserThenDeniedDecision() {
		MessageExpressionAuthorizationManager manager = new MessageExpressionAuthorizationManager("hasRole('ADMIN')");
		TestingAuthenticationToken authentication = new TestingAuthenticationToken("user", "password", "ROLE_USER");
		AuthorizationResult result = manager.authorize(() -> authentication,
				new MessageAuthorizationContext<>(new GenericMessage<>("message")));
		assertThat(result).isNotNull();
		assertThat(result.isGranted()).isFalse();
	}

}
