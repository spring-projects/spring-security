/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.webauthn.api;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class AuthenticatorTransportTests {

	@Test
	void usbWhenDeserializedThenSameAsConstant() {
		assertThat(SerializationTestUtils.serializeAndDeserialize(AuthenticatorTransport.USB))
			.isSameAs(AuthenticatorTransport.USB);
	}

	@Test
	void nfcWhenDeserializedThenSameAsConstant() {
		assertThat(SerializationTestUtils.serializeAndDeserialize(AuthenticatorTransport.NFC))
			.isSameAs(AuthenticatorTransport.NFC);
	}

	@Test
	void bleWhenDeserializedThenSameAsConstant() {
		assertThat(SerializationTestUtils.serializeAndDeserialize(AuthenticatorTransport.BLE))
			.isSameAs(AuthenticatorTransport.BLE);
	}

	@Test
	void smartCardWhenDeserializedThenSameAsConstant() {
		assertThat(SerializationTestUtils.serializeAndDeserialize(AuthenticatorTransport.SMART_CARD))
			.isSameAs(AuthenticatorTransport.SMART_CARD);
	}

	@Test
	void hybridWhenDeserializedThenSameAsConstant() {
		assertThat(SerializationTestUtils.serializeAndDeserialize(AuthenticatorTransport.HYBRID))
			.isSameAs(AuthenticatorTransport.HYBRID);
	}

	@Test
	void internalWhenDeserializedThenSameAsConstant() {
		assertThat(SerializationTestUtils.serializeAndDeserialize(AuthenticatorTransport.INTERNAL))
			.isSameAs(AuthenticatorTransport.INTERNAL);
	}

	@Test
	void usbWhenSameValueThenEquals() {
		assertThat(new AuthenticatorTransport("usb")).isEqualTo(AuthenticatorTransport.USB);
	}

	@Test
	void usbWhenSameValueThenHashCodeMatches() {
		assertThat(new AuthenticatorTransport("usb")).hasSameHashCodeAs(AuthenticatorTransport.USB);
	}

	@Test
	void usbWhenDifferentValueThenNotEquals() {
		assertThat(AuthenticatorTransport.USB).isNotEqualTo(AuthenticatorTransport.NFC);
	}

	@Test
	void valuesThenContainsAllAuthenticatorTransports() {
		assertThat(AuthenticatorTransport.values()).containsExactly(AuthenticatorTransport.USB,
				AuthenticatorTransport.NFC, AuthenticatorTransport.BLE, AuthenticatorTransport.SMART_CARD,
				AuthenticatorTransport.HYBRID, AuthenticatorTransport.INTERNAL);
	}

}
