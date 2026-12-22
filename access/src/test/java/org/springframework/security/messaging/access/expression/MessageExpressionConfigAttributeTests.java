/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.messaging.access.expression;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import org.springframework.expression.EvaluationContext;
import org.springframework.expression.Expression;
import org.springframework.messaging.Message;
import org.springframework.messaging.simp.SimpMessageHeaderAccessor;
import org.springframework.messaging.support.MessageBuilder;
import org.springframework.security.messaging.util.matcher.MessageMatcher;
import org.springframework.security.messaging.util.matcher.PathPatternMessageMatcher;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

@ExtendWith(MockitoExtension.class)
@SuppressWarnings("deprecation")
public class MessageExpressionConfigAttributeTests {

	@Mock
	Expression expression;

	@Mock
	MessageMatcher<?> matcher;

	MessageExpressionConfigAttribute attribute;

	@BeforeEach
	public void setup() {
		this.attribute = new MessageExpressionConfigAttribute(this.expression, this.matcher);
	}

	@Test
	public void constructorNullExpression() {
		assertThatIllegalArgumentException().isThrownBy(() -> new MessageExpressionConfigAttribute(null, this.matcher));
	}

	@Test
	public void constructorNullMatcher() {
		assertThatIllegalArgumentException()
			.isThrownBy(() -> new MessageExpressionConfigAttribute(this.expression, null));
	}

	@Test
	public void getAuthorizeExpression() {
		assertThat(this.attribute.getAuthorizeExpression()).isSameAs(this.expression);
	}

	@Test
	public void getAttribute() {
		assertThat(this.attribute.getAttribute()).isNull();
	}

	@Test
	public void toStringUsesExpressionString() {
		given(this.expression.getExpressionString()).willReturn("toString");
		assertThat(this.attribute.toString()).isEqualTo(this.expression.getExpressionString());
	}

	@Test
	public void postProcessContext() {
		PathPatternMessageMatcher matcher = PathPatternMessageMatcher.withDefaults().matcher("/topics/{topic}/**");
		// @formatter:off
		Message<?> message = MessageBuilder.withPayload("M")
				.setHeader(SimpMessageHeaderAccessor.DESTINATION_HEADER, "/topics/someTopic/sub1")
				.build();
		// @formatter:on
		EvaluationContext context = mock(EvaluationContext.class);
		this.attribute = new MessageExpressionConfigAttribute(this.expression, matcher);
		this.attribute.postProcess(context, message);
		verify(context).setVariable("topic", "someTopic");
	}

}
