/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.client.jackson2;

import java.util.stream.Stream;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.fasterxml.jackson.databind.util.StdConverter;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import org.springframework.security.oauth2.core.ClientAuthenticationMethod;

import static org.assertj.core.api.Assertions.assertThat;

@SuppressWarnings("removal")
public class StdConvertersTests {

	private final StdConverter<JsonNode, ClientAuthenticationMethod> clientAuthenticationMethodConverter = new StdConverters.ClientAuthenticationMethodConverter();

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
