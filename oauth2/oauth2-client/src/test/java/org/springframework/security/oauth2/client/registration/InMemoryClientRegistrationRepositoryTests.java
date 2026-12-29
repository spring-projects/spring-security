/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.client.registration;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.assertj.core.api.Assertions.assertThatIllegalStateException;

/**
 * Tests for {@link InMemoryClientRegistrationRepository}.
 *
 * @author Rob Winch
 * @author Vedran Pavic
 * @since 5.0
 */
public class InMemoryClientRegistrationRepositoryTests {

	private ClientRegistration registration = TestClientRegistrations.clientRegistration().build();

	private InMemoryClientRegistrationRepository clients = new InMemoryClientRegistrationRepository(this.registration);

	@Test
	public void constructorListClientRegistrationWhenNullThenIllegalArgumentException() {
		assertThatIllegalArgumentException()
			.isThrownBy(() -> new InMemoryClientRegistrationRepository((List<ClientRegistration>) null));
	}

	@Test
	public void constructorListClientRegistrationWhenEmptyThenIllegalArgumentException() {
		assertThatIllegalArgumentException()
			.isThrownBy(() -> new InMemoryClientRegistrationRepository(Collections.emptyList()));
	}

	@Test
	public void constructorMapClientRegistrationWhenNullThenIllegalArgumentException() {
		assertThatIllegalArgumentException()
			.isThrownBy(() -> new InMemoryClientRegistrationRepository((Map<String, ClientRegistration>) null));
	}

	@Test
	public void constructorMapClientRegistrationWhenEmptyMapThenRepositoryIsEmpty() {
		InMemoryClientRegistrationRepository clients = new InMemoryClientRegistrationRepository(new HashMap<>());
		assertThat(clients).isEmpty();
	}

	@Test
	public void constructorListClientRegistrationWhenDuplicateIdThenIllegalArgumentException() {
		List<ClientRegistration> registrations = Arrays.asList(this.registration, this.registration);
		assertThatIllegalStateException().isThrownBy(() -> new InMemoryClientRegistrationRepository(registrations));
	}

	@Test
	public void findByRegistrationIdWhenFoundThenFound() {
		String id = this.registration.getRegistrationId();
		assertThat(this.clients.findByRegistrationId(id)).isEqualTo(this.registration);
	}

	@Test
	public void findByRegistrationIdWhenNotFoundThenNull() {
		String id = this.registration.getRegistrationId() + "MISSING";
		assertThat(this.clients.findByRegistrationId(id)).isNull();
	}

	@Test
	public void findByRegistrationIdWhenNullIdThenIllegalArgumentException() {
		assertThatIllegalArgumentException().isThrownBy(() -> this.clients.findByRegistrationId(null));
	}

	@Test
	public void iteratorWhenRemoveThenThrowsUnsupportedOperationException() {
		assertThatExceptionOfType(UnsupportedOperationException.class).isThrownBy(this.clients.iterator()::remove);
	}

	@Test
	public void iteratorWhenGetThenContainsAll() {
		assertThat(this.clients).containsOnly(this.registration);
	}

	@Test
	public void constructorWhenVarArgsThenIllegalArgumentException() {
		assertThatIllegalArgumentException().isThrownBy(() -> new InMemoryClientRegistrationRepository());
		assertThatIllegalArgumentException()
			.isThrownBy(() -> new InMemoryClientRegistrationRepository((ClientRegistration[]) null));
		assertThatIllegalArgumentException()
			.isThrownBy(() -> new InMemoryClientRegistrationRepository((ClientRegistration) null));
	}

}
