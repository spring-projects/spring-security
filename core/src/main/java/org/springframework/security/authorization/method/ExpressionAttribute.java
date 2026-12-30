/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.authorization.method;

import org.springframework.expression.Expression;

/**
 * An {@link Expression} attribute.
 *
 * @author Evgeniy Cheban
 * @since 5.5
 */
class ExpressionAttribute {

	private final Expression expression;

	/**
	 * Creates an instance.
	 * @param expression the {@link Expression} to use
	 */
	ExpressionAttribute(Expression expression) {
		this.expression = expression;
	}

	/**
	 * Returns the {@link Expression}.
	 * @return the {@link Expression} to use
	 */
	Expression getExpression() {
		return this.expression;
	}

	@Override
	public String toString() {
		return getClass().getSimpleName() + " [Expression="
				+ ((this.expression != null) ? this.expression.getExpressionString() : null) + "]";
	}

}
