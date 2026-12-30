/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.client.web.client;

import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.reflect.Method;

import org.junit.jupiter.api.Test;

import org.springframework.core.annotation.AnnotationConfigurationException;
import org.springframework.security.oauth2.client.annotation.ClientRegistrationId;
import org.springframework.security.oauth2.client.web.ClientAttributes;
import org.springframework.util.ReflectionUtils;
import org.springframework.web.service.invoker.HttpRequestValues;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;

/**
 * Unit tests for {@link ClientRegistrationIdProcessor}.
 *
 * @author Rob Winch
 * @since 7.0
 * @see ClientRegistrationIdProcessorWebClientTests
 * @see ClientRegistrationIdProcessorRestClientTests
 */
class ClientRegistrationIdProcessorTests {

	private static final String REGISTRATION_ID = "registrationId";

	ClientRegistrationIdProcessor processor = ClientRegistrationIdProcessor.DEFAULT_INSTANCE;

	@Test
	void processWhenClientRegistrationIdPresentThenSet() {
		HttpRequestValues.Builder builder = HttpRequestValues.builder();
		Method hasClientRegistrationId = ReflectionUtils.findMethod(RestService.class, "hasClientRegistrationId");
		this.processor.process(hasClientRegistrationId, null, null, builder);

		String registrationId = ClientAttributes.resolveClientRegistrationId(builder.build().getAttributes());
		assertThat(registrationId).isEqualTo(REGISTRATION_ID);
	}

	@Test
	void processWhenMetaClientRegistrationIdPresentThenSet() {
		HttpRequestValues.Builder builder = HttpRequestValues.builder();
		Method hasClientRegistrationId = ReflectionUtils.findMethod(RestService.class, "hasMetaClientRegistrationId");
		this.processor.process(hasClientRegistrationId, null, null, builder);

		String registrationId = ClientAttributes.resolveClientRegistrationId(builder.build().getAttributes());
		assertThat(registrationId).isEqualTo(REGISTRATION_ID);
	}

	@Test
	void processWhenNoClientRegistrationIdPresentThenNull() {
		HttpRequestValues.Builder builder = HttpRequestValues.builder();
		Method hasClientRegistrationId = ReflectionUtils.findMethod(RestService.class, "noClientRegistrationId");
		this.processor.process(hasClientRegistrationId, null, null, builder);

		String registrationId = ClientAttributes.resolveClientRegistrationId(builder.build().getAttributes());
		assertThat(registrationId).isNull();
	}

	@Test
	void processWhenClientRegistrationIdPresentOnDeclaringClassThenSet() {
		HttpRequestValues.Builder builder = HttpRequestValues.builder();
		Method declaringClassHasClientRegistrationId = ReflectionUtils.findMethod(TypeAnnotatedRestService.class,
				"declaringClassHasClientRegistrationId");
		this.processor.process(declaringClassHasClientRegistrationId, null, null, builder);

		String registrationId = ClientAttributes.resolveClientRegistrationId(builder.build().getAttributes());
		assertThat(registrationId).isEqualTo(REGISTRATION_ID);
	}

	@Test
	void processWhenDuplicateClientRegistrationIdPresentOnAggregateServiceThenException() {
		HttpRequestValues.Builder builder = HttpRequestValues.builder();
		Method shouldFailDueToDuplicateClientRegistrationId = ReflectionUtils.findMethod(AggregateRestService.class,
				"shouldFailDueToDuplicateClientRegistrationId");

		assertThatExceptionOfType(AnnotationConfigurationException.class).isThrownBy(
				() -> this.processor.process(shouldFailDueToDuplicateClientRegistrationId, null, null, builder));
	}

	interface RestService {

		@ClientRegistrationId(REGISTRATION_ID)
		void hasClientRegistrationId();

		@MetaClientRegistrationId
		void hasMetaClientRegistrationId();

		void noClientRegistrationId();

	}

	@Retention(RetentionPolicy.RUNTIME)
	@ClientRegistrationId(REGISTRATION_ID)
	@interface MetaClientRegistrationId {

	}

	@ClientRegistrationId(REGISTRATION_ID)
	interface TypeAnnotatedRestService {

		void declaringClassHasClientRegistrationId();

	}

	@ClientRegistrationId("a")
	interface ARestService {

	}

	@ClientRegistrationId("b")
	interface BRestService {

	}

	interface AggregateRestService extends ARestService, BRestService {

		void shouldFailDueToDuplicateClientRegistrationId();

	}

}
