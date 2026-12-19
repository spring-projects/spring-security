/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.jackson2;

import java.util.Collections;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.skyscreamer.jsonassert.JSONAssert;

import static org.assertj.core.api.Assertions.assertThat;

class UnmodifiableMapDeserializerTests extends AbstractMixinTests {

	// @formatter:off
	private static final String DEFAULT_MAP_JSON = "{"
			+ "\"@class\": \"java.util.Collections$UnmodifiableMap\","
			+ "\"Key\": \"Value\""
			+ "}";
	// @formatter:on

	@Test
	void shouldSerialize() throws Exception {
		String mapJson = mapper
			.writeValueAsString(Collections.unmodifiableMap(Collections.singletonMap("Key", "Value")));

		JSONAssert.assertEquals(DEFAULT_MAP_JSON, mapJson, true);
	}

	@Test
	void shouldDeserialize() throws Exception {
		Map<String, String> map = mapper.readValue(DEFAULT_MAP_JSON,
				Collections.unmodifiableMap(Collections.emptyMap()).getClass());

		assertThat(map).isNotNull()
			.isInstanceOf(Collections.unmodifiableMap(Collections.emptyMap()).getClass())
			.containsAllEntriesOf(Collections.singletonMap("Key", "Value"));
	}

}
