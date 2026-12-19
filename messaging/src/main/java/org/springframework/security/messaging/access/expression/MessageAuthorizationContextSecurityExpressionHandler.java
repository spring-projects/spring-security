/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.messaging.access.expression;

import java.util.Map;
import java.util.function.Supplier;

import org.jspecify.annotations.Nullable;

import org.springframework.expression.EvaluationContext;
import org.springframework.expression.ExpressionParser;
import org.springframework.messaging.Message;
import org.springframework.security.access.expression.SecurityExpressionHandler;
import org.springframework.security.core.Authentication;
import org.springframework.security.messaging.access.intercept.MessageAuthorizationContext;

/**
 * An expression handler for {@link MessageAuthorizationContext}.
 *
 * @author Josh Cummings
 * @since 5.8
 */
public final class MessageAuthorizationContextSecurityExpressionHandler
		implements SecurityExpressionHandler<MessageAuthorizationContext<?>> {

	private final SecurityExpressionHandler<Message<?>> delegate;

	@SuppressWarnings("rawtypes")
	public MessageAuthorizationContextSecurityExpressionHandler() {
		this(new DefaultMessageSecurityExpressionHandler());
	}

	public MessageAuthorizationContextSecurityExpressionHandler(
			SecurityExpressionHandler<Message<?>> expressionHandler) {
		this.delegate = expressionHandler;
	}

	@Override
	public ExpressionParser getExpressionParser() {
		return this.delegate.getExpressionParser();
	}

	@Override
	public EvaluationContext createEvaluationContext(@Nullable Authentication authentication,
			MessageAuthorizationContext<?> message) {
		return createEvaluationContext(() -> authentication, message);
	}

	@Override
	public EvaluationContext createEvaluationContext(Supplier<? extends @Nullable Authentication> authentication,
			MessageAuthorizationContext<?> message) {
		EvaluationContext context = this.delegate.createEvaluationContext(authentication, message.getMessage());
		Map<String, String> variables = message.getVariables();
		if (variables != null) {
			for (Map.Entry<String, String> entry : variables.entrySet()) {
				context.setVariable(entry.getKey(), entry.getValue());
			}
		}
		return context;
	}

}
