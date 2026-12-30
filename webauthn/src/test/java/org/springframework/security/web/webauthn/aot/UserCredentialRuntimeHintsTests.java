/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.webauthn.aot;

import java.util.stream.Stream;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

import org.springframework.aot.hint.RuntimeHints;
import org.springframework.aot.hint.RuntimeHintsRegistrar;
import org.springframework.aot.hint.predicate.RuntimeHintsPredicates;
import org.springframework.core.io.support.SpringFactoriesLoader;
import org.springframework.util.ClassUtils;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests for {@link UserCredentialRuntimeHints}
 *
 * @author Max Batischev
 */
public class UserCredentialRuntimeHintsTests {

	private final RuntimeHints hints = new RuntimeHints();

	@BeforeEach
	void setup() {
		SpringFactoriesLoader.forResourceLocation("META-INF/spring/aot.factories")
			.load(RuntimeHintsRegistrar.class)
			.forEach((registrar) -> registrar.registerHints(this.hints, ClassUtils.getDefaultClassLoader()));
	}

	@ParameterizedTest
	@MethodSource("getClientRecordsSqlFiles")
	void credentialRecordsSqlFilesHasHints(String schemaFile) {
		assertThat(RuntimeHintsPredicates.resource().forResource(schemaFile)).accepts(this.hints);
	}

	private static Stream<String> getClientRecordsSqlFiles() {
		return Stream.of("org/springframework/security/user-credentials-schema.sql",
				"org/springframework/security/user-credentials-schema-postgres.sql");
	}

}
