/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.authorization.method;

import org.jspecify.annotations.Nullable;
import reactor.core.publisher.Mono;

import org.springframework.expression.EvaluationContext;
import org.springframework.expression.EvaluationException;
import org.springframework.expression.Expression;
import org.springframework.security.authorization.AuthorizationResult;
import org.springframework.security.authorization.ExpressionAuthorizationDecision;
import org.springframework.security.authorization.ReactiveAuthorizationManager;
import org.springframework.security.core.Authentication;
import org.springframework.util.Assert;

/**
 * For internal use only, as this contract is likely to change.
 *
 * @author Evgeniy Cheban
 * @since 5.8
 */
final class ReactiveExpressionUtils {

	static Mono<AuthorizationResult> evaluate(Expression expr, EvaluationContext ctx) {
		return evaluate(expr, ctx, Mono.empty(), null);
	}

	static <T> Mono<AuthorizationResult> evaluate(Expression expr, EvaluationContext ctx,
			Mono<Authentication> authentication, @Nullable T context) {
		return Mono.defer(() -> {
			Object value;
			try {
				value = expr.getValue(ctx);
			}
			catch (EvaluationException ex) {
				return Mono.error(() -> new IllegalArgumentException(
						"Failed to evaluate expression '" + expr.getExpressionString() + "'", ex));
			}
			if (value instanceof ReactiveAuthorizationManager<?> manager) {
				Assert.notNull(context, "context cannot be null");
				return ((ReactiveAuthorizationManager<T>) manager).authorize(authentication, context);
			}
			if (value instanceof Mono<?> mono) {
				return mono.flatMap((data) -> adapt(expr, data));
			}
			return adapt(expr, value);
		});
	}

	private static Mono<AuthorizationResult> adapt(Expression expr, @Nullable Object value) {
		if (value instanceof Boolean granted) {
			return Mono.just(new ExpressionAuthorizationDecision(granted, expr));
		}
		if (value instanceof AuthorizationResult decision) {
			return Mono.just(decision);
		}
		return createInvalidReturnTypeMono(expr);
	}

	static Mono<Boolean> evaluateAsBoolean(Expression expr, EvaluationContext ctx) {
		return Mono.defer(() -> {
			Object value;
			try {
				value = expr.getValue(ctx);
			}
			catch (EvaluationException ex) {
				return Mono.error(() -> new IllegalArgumentException(
						"Failed to evaluate expression '" + expr.getExpressionString() + "'", ex));
			}
			if (value instanceof Boolean) {
				return Mono.just((Boolean) value);
			}
			if (value instanceof Mono<?>) {
				Mono<?> monoValue = (Mono<?>) value;
				// @formatter:off
				return monoValue
						.filter(Boolean.class::isInstance)
						.map(Boolean.class::cast)
						.switchIfEmpty(createInvalidReturnTypeMono(expr));
				// @formatter:on
			}
			return createInvalidReturnTypeMono(expr);
		});
	}

	private static <T> Mono<T> createInvalidReturnTypeMono(Expression expr) {
		return Mono.error(() -> new IllegalStateException("Expression: '" + expr.getExpressionString()
				+ "' must return boolean, Mono<Boolean>, AuthorizationResult, or Mono<AuthorizationResult>"));
	}

	private ReactiveExpressionUtils() {
	}

}
