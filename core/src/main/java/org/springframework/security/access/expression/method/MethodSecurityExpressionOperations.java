/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.access.expression.method;

import org.jspecify.annotations.Nullable;

import org.springframework.security.access.expression.SecurityExpressionOperations;

/**
 * Interface which must be implemented if you want to use filtering in method security
 * expressions.
 *
 * @author Luke Taylor
 * @since 3.1.1
 */
public interface MethodSecurityExpressionOperations extends SecurityExpressionOperations {

	void setFilterObject(Object filterObject);

	@Nullable Object getFilterObject();

	void setReturnObject(@Nullable Object returnObject);

	@Nullable Object getReturnObject();

	@Nullable Object getThis();

}
