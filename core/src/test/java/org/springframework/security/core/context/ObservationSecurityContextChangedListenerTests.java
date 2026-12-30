/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.core.context;

import java.util.function.Supplier;

import io.micrometer.observation.Observation;
import io.micrometer.observation.ObservationRegistry;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import org.springframework.security.authentication.TestingAuthenticationToken;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;

/**
 * Tests for {@link ObservationSecurityContextChangedListener}
 */
public class ObservationSecurityContextChangedListenerTests {

	private SecurityContext one = new SecurityContextImpl(new TestingAuthenticationToken("user", "pass"));

	private SecurityContext two = new SecurityContextImpl(new TestingAuthenticationToken("admin", "pass"));

	private ObservationRegistry observationRegistry;

	private ObservationSecurityContextChangedListener tested;

	@BeforeEach
	void setup() {
		this.observationRegistry = mock(ObservationRegistry.class);
		this.tested = new ObservationSecurityContextChangedListener(this.observationRegistry);
	}

	@Test
	void securityContextChangedWhenNoObservationThenNoEvents() {
		given(this.observationRegistry.getCurrentObservation()).willReturn(null);
		this.tested.securityContextChanged(new SecurityContextChangedEvent(this.one, this.two));
	}

	@Test
	void securityContextChangedWhenClearedEventThenAddsClearEventToObservation() {
		Observation observation = mock(Observation.class);
		given(this.observationRegistry.getCurrentObservation()).willReturn(observation);
		Supplier<SecurityContext> one = mock(Supplier.class);
		this.tested
			.securityContextChanged(new SecurityContextChangedEvent(one, SecurityContextChangedEvent.NO_CONTEXT));
		ArgumentCaptor<Observation.Event> event = ArgumentCaptor.forClass(Observation.Event.class);
		verify(observation).event(event.capture());
		assertThat(event.getValue().getName())
			.isEqualTo(ObservationSecurityContextChangedListener.SECURITY_CONTEXT_CLEARED);
		verifyNoInteractions(one);
	}

	@Test
	void securityContextChangedWhenNoChangeThenNoEventAddedToObservation() {
		Observation observation = mock(Observation.class);
		given(this.observationRegistry.getCurrentObservation()).willReturn(observation);
		this.tested.securityContextChanged(new SecurityContextChangedEvent(this.one, this.one));
		verifyNoInteractions(observation);
	}

	@Test
	void securityContextChangedWhenChangedEventThenAddsChangeEventToObservation() {
		Observation observation = mock(Observation.class);
		given(this.observationRegistry.getCurrentObservation()).willReturn(observation);
		this.tested.securityContextChanged(new SecurityContextChangedEvent(this.one, this.two));
		ArgumentCaptor<Observation.Event> event = ArgumentCaptor.forClass(Observation.Event.class);
		verify(observation).event(event.capture());
		assertThat(event.getValue().getName())
			.isEqualTo(ObservationSecurityContextChangedListener.SECURITY_CONTEXT_CHANGED);
	}

	@Test
	void securityContextChangedWhenCreatedEventThenAddsCreatedEventToObservation() {
		Observation observation = mock(Observation.class);
		given(this.observationRegistry.getCurrentObservation()).willReturn(observation);
		this.tested.securityContextChanged(new SecurityContextChangedEvent(null, this.one));
		ArgumentCaptor<Observation.Event> event = ArgumentCaptor.forClass(Observation.Event.class);
		verify(observation).event(event.capture());
		assertThat(event.getValue().getName())
			.isEqualTo(ObservationSecurityContextChangedListener.SECURITY_CONTEXT_CREATED);
	}

	@Test
	void securityContextChangedWhenClearedEventThenAddsClearedEventToObservation() {
		Observation observation = mock(Observation.class);
		given(this.observationRegistry.getCurrentObservation()).willReturn(observation);
		this.tested.securityContextChanged(new SecurityContextChangedEvent(this.one, new SecurityContextImpl()));
		ArgumentCaptor<Observation.Event> event = ArgumentCaptor.forClass(Observation.Event.class);
		verify(observation).event(event.capture());
		assertThat(event.getValue().getName())
			.isEqualTo(ObservationSecurityContextChangedListener.SECURITY_CONTEXT_CLEARED);
	}

	@Test
	void securityContextChangedWhenBothNullThenNoNullPointerException() {
		Observation observation = mock(Observation.class);
		given(this.observationRegistry.getCurrentObservation()).willReturn(observation);
		this.tested.securityContextChanged(
				new SecurityContextChangedEvent(new SecurityContextImpl(), new SecurityContextImpl()));
	}

}
