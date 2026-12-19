/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.messaging.access.expression;

import org.springframework.expression.EvaluationContext;

/**
 * Allows post processing the {@link EvaluationContext}.
 *
 * <p>
 * This API is intentionally kept package scope as it may evolve over time.
 * </p>
 *
 * @author Daniel Bustamante Ospina
 * @since 5.2
 * @deprecated Since {@link MessageExpressionVoter} is deprecated, there is no more need
 * for this class
 */
@Deprecated
interface EvaluationContextPostProcessor<I> {

	/**
	 * Allows post processing of the {@link EvaluationContext}. Implementations may return
	 * a new instance of {@link EvaluationContext} or modify the {@link EvaluationContext}
	 * that was passed in.
	 * @param context the original {@link EvaluationContext}
	 * @param invocation the security invocation object (i.e. Message)
	 * @return the updated context.
	 */
	EvaluationContext postProcess(EvaluationContext context, I invocation);

}
