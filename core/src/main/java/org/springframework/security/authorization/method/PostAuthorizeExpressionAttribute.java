/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.authorization.method;

import org.springframework.expression.Expression;
import org.springframework.util.Assert;

/**
 * An {@link ExpressionAttribute} that carries additional properties for
 * {@code @PostAuthorize}.
 *
 * @author Marcus da Coregio
 */
class PostAuthorizeExpressionAttribute extends ExpressionAttribute {

	private final MethodAuthorizationDeniedHandler handler;

	PostAuthorizeExpressionAttribute(Expression expression, MethodAuthorizationDeniedHandler handler) {
		super(expression);
		Assert.notNull(handler, "handler cannot be null");
		this.handler = handler;
	}

	MethodAuthorizationDeniedHandler getHandler() {
		return this.handler;
	}

}
