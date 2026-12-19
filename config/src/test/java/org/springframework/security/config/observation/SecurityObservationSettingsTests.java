/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.config.observation;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests for {@link SecurityObservationSettings}
 */
public class SecurityObservationSettingsTests {

	@Test
	void withDefaultsThenFilterOffAuthenticationOnAuthorizationOn() {
		SecurityObservationSettings defaults = SecurityObservationSettings.withDefaults().build();
		assertThat(defaults.shouldObserveRequests()).isFalse();
		assertThat(defaults.shouldObserveAuthentications()).isTrue();
		assertThat(defaults.shouldObserveAuthorizations()).isTrue();
	}

	@Test
	void noObservationsWhenConstructedThenAllOff() {
		SecurityObservationSettings defaults = SecurityObservationSettings.noObservations();
		assertThat(defaults.shouldObserveRequests()).isFalse();
		assertThat(defaults.shouldObserveAuthentications()).isFalse();
		assertThat(defaults.shouldObserveAuthorizations()).isFalse();
	}

	@Test
	void withDefaultsWhenExclusionsThenInstanceReflects() {
		SecurityObservationSettings defaults = SecurityObservationSettings.withDefaults()
			.shouldObserveAuthentications(false)
			.shouldObserveAuthorizations(false)
			.shouldObserveRequests(true)
			.build();
		assertThat(defaults.shouldObserveRequests()).isTrue();
		assertThat(defaults.shouldObserveAuthentications()).isFalse();
		assertThat(defaults.shouldObserveAuthorizations()).isFalse();
	}

}
