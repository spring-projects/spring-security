/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.access.expression;

import org.junit.jupiter.api.Test;

import org.springframework.expression.Expression;
import org.springframework.expression.spel.standard.SpelExpressionParser;
import org.springframework.expression.spel.support.StandardEvaluationContext;

import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

class ExpressionUtilsTests {

	@Test
	void evaluateAsBooleanWhenExpressionNullThenFalse() {
		SpelExpressionParser parser = new SpelExpressionParser();
		Expression expression = parser.parseExpression("null");
		StandardEvaluationContext context = new StandardEvaluationContext(this);
		assertThatIllegalArgumentException().isThrownBy(() -> ExpressionUtils.evaluateAsBoolean(expression, context));
	}

}
