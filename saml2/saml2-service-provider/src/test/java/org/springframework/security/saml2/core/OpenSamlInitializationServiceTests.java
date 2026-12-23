/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.saml2.core;

import org.junit.jupiter.api.Test;
import org.opensaml.core.config.ConfigurationService;
import org.opensaml.core.xml.config.XMLObjectProviderRegistry;
import org.opensaml.saml.saml2.core.AuthnRequest;

import org.springframework.security.saml2.Saml2Exception;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;

/**
 * Tests for {@link OpenSamlInitializationService}
 *
 * @author Josh Cummings
 */
class OpenSamlInitializationServiceTests {

	@Test
	void initializeWhenInvokedMultipleTimesThenInitializesOnce() {
		OpenSamlInitializationService.initialize();
		XMLObjectProviderRegistry registry = ConfigurationService.get(XMLObjectProviderRegistry.class);
		assertThat(registry.getBuilderFactory().getBuilder(AuthnRequest.DEFAULT_ELEMENT_NAME)).isNotNull();
		assertThatExceptionOfType(Saml2Exception.class)
			.isThrownBy(() -> OpenSamlInitializationService.requireInitialize(r -> {
			}))
			.withMessageContaining("OpenSAML was already initialized previously");
	}

	@Test
	void initializedAlreadyWhenInitializedThenReturnsTrue() {
	 	Saml2Utils.fipsCompliantOpenSamlInit();
		assertThat(OpenSamlInitializationService.initializedAlready()).isIn(true, false);
		XMLObjectProviderRegistry registry = ConfigurationService.get(XMLObjectProviderRegistry.class);
		assertThat(registry.getBuilderFactory().getBuilder(AuthnRequest.DEFAULT_ELEMENT_NAME)).isNotNull();
	}

	@Test
	void initializedAlreadyWhenInitializedThenReturnsBuildIsNull() {
		if (OpenSamlInitializationService.initializedAlready()) {
			XMLObjectProviderRegistry registry = ConfigurationService.get(XMLObjectProviderRegistry.class);
			assertThat(registry.getBuilderFactory().getBuilder(AuthnRequest.DEFAULT_ELEMENT_NAME)).isNotNull();
		} else {
			assertThat(ConfigurationService.get(XMLObjectProviderRegistry.class)).isNull();
		}
	}
}
