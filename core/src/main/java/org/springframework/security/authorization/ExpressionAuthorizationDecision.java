/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.authorization;

import org.springframework.expression.Expression;

/**
 * Represents an {@link AuthorizationDecision} based on a {@link Expression}.
 *
 * @author Marcus Da Coregio
 * @since 5.8
 */
@SuppressWarnings("serial")
public class ExpressionAuthorizationDecision extends AuthorizationDecision {

	private final Expression expression;

	public ExpressionAuthorizationDecision(boolean granted, Expression expressionAttribute) {
		super(granted);
		this.expression = expressionAttribute;
	}

	public Expression getExpression() {
		return this.expression;
	}

	@Override
	public String toString() {
		return getClass().getSimpleName() + " [" + "granted=" + isGranted() + ", expressionAttribute="
				+ this.expression.getExpressionString() + ']';
	}

}
