/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.client.jackson;

import java.util.stream.Stream;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;
import tools.jackson.databind.util.StdConverter;

import org.springframework.security.oauth2.core.ClientAuthenticationMethod;

import static org.assertj.core.api.Assertions.assertThat;

public class StdConvertersTests {

	private final StdConverter<JsonNode, ClientAuthenticationMethod> clientAuthenticationMethodConverter = new org.springframework.security.oauth2.client.jackson.StdConverters.ClientAuthenticationMethodConverter();

	@ParameterizedTest
	@MethodSource("convertWhenClientAuthenticationMethodConvertedThenDeserializes")
	void convertWhenClientAuthenticationMethodConvertedThenDeserializes(String clientAuthenticationMethod) {
		ObjectNode jsonNode = JsonNodeFactory.instance.objectNode();
		jsonNode.put("value", clientAuthenticationMethod);
		ClientAuthenticationMethod actual = this.clientAuthenticationMethodConverter.convert(jsonNode);
		assertThat(actual.getValue()).isEqualTo(clientAuthenticationMethod);
	}

	static Stream<Arguments> convertWhenClientAuthenticationMethodConvertedThenDeserializes() {
		return Stream.of(Arguments.of(ClientAuthenticationMethod.CLIENT_SECRET_BASIC.getValue()),
				Arguments.of(ClientAuthenticationMethod.CLIENT_SECRET_POST.getValue()),
				Arguments.of(ClientAuthenticationMethod.PRIVATE_KEY_JWT.getValue()),
				Arguments.of(ClientAuthenticationMethod.NONE.getValue()), Arguments.of("custom_method"));
	}

}
