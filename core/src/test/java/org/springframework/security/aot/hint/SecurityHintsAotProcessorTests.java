/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.aot.hint;

import org.junit.jupiter.api.Test;

import org.springframework.aot.generate.GenerationContext;
import org.springframework.aot.test.generate.TestGenerationContext;
import org.springframework.beans.factory.config.BeanDefinition;
import org.springframework.context.annotation.AnnotationConfigApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Role;
import org.springframework.context.aot.ApplicationContextAotGenerator;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

/**
 * Tests for {@link SecurityHintsAotProcessor}
 */
public class SecurityHintsAotProcessorTests {

	@Test
	void applyToWhenSecurityHintsRegistrarThenInvokes() {
		GenerationContext generationContext = new TestGenerationContext();
		AnnotationConfigApplicationContext context = new AnnotationConfigApplicationContext();
		context.register(AppConfig.class);
		ApplicationContextAotGenerator generator = new ApplicationContextAotGenerator();
		generator.processAheadOfTime(context, generationContext);
		verify(context.getBean(SecurityHintsRegistrar.class)).registerHints(any(), any());
	}

	@Configuration
	static class AppConfig {

		@Bean
		@Role(BeanDefinition.ROLE_INFRASTRUCTURE)
		static SecurityHintsRegistrar hints() {
			return mock(SecurityHintsRegistrar.class);
		}

	}

}
