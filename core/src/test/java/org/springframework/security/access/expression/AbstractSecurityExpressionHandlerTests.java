/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.access.expression;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import org.springframework.context.annotation.AnnotationConfigApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.expression.Expression;
import org.springframework.expression.spel.standard.SpelExpressionParser;
import org.springframework.security.authorization.AuthorizationManagerFactory;
import org.springframework.security.core.Authentication;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.mockito.Mockito.mock;

/**
 * @author Luke Taylor
 */
@ExtendWith(MockitoExtension.class)
public class AbstractSecurityExpressionHandlerTests {

	@Mock
	private AuthorizationManagerFactory<Object> authorizationManagerFactory;

	private AbstractSecurityExpressionHandler<Object> handler;

	@BeforeEach
	public void setUp() {
		this.handler = new AbstractSecurityExpressionHandler<Object>() {
			@Override
			protected SecurityExpressionOperations createSecurityExpressionRoot(Authentication authentication,
					Object o) {
				return new SecurityExpressionRoot(authentication) {
				};
			}
		};
	}

	@Test
	public void beanNamesAreCorrectlyResolved() {
		this.handler.setApplicationContext(new AnnotationConfigApplicationContext(TestConfiguration.class));
		Expression expression = this.handler.getExpressionParser()
			.parseExpression("@number10.compareTo(@number20) < 0");
		assertThat(expression.getValue(this.handler.createEvaluationContext(mock(Authentication.class), new Object())))
			.isEqualTo(true);
	}

	@Test
	public void setExpressionParserNull() {
		assertThatIllegalArgumentException().isThrownBy(() -> this.handler.setExpressionParser(null));
	}

	@Test
	public void setExpressionParser() {
		SpelExpressionParser parser = new SpelExpressionParser();
		this.handler.setExpressionParser(parser);
		assertThat(parser == this.handler.getExpressionParser()).isTrue();
	}

	@Test
	public void setAuthorizationManagerFactoryNull() {
		assertThatIllegalArgumentException().isThrownBy(() -> this.handler.setAuthorizationManagerFactory(null));
	}

	@Test
	public void setAuthorizationManagerFactory() {
		this.handler.setAuthorizationManagerFactory(this.authorizationManagerFactory);
		assertThat(this.handler.getAuthorizationManagerFactory()).isSameAs(this.authorizationManagerFactory);
	}

	@Configuration
	static class TestConfiguration {

		@Bean
		Integer number10() {
			return 10;
		}

		@Bean
		Integer number20() {
			return 20;
		}

	}

}
