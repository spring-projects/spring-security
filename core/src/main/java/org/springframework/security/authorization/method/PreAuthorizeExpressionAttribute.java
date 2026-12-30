/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.authorization.method;

import org.springframework.expression.Expression;
import org.springframework.util.Assert;

/**
 * An {@link ExpressionAttribute} that carries additional properties for
 * {@code @PreAuthorize}.
 *
 * @author Marcus da Coregio
 */
class PreAuthorizeExpressionAttribute extends ExpressionAttribute {

	private final MethodAuthorizationDeniedHandler handler;

	PreAuthorizeExpressionAttribute(Expression expression, MethodAuthorizationDeniedHandler handler) {
		super(expression);
		Assert.notNull(handler, "handler cannot be null");
		this.handler = handler;
	}

	MethodAuthorizationDeniedHandler getHandler() {
		return this.handler;
	}

}
