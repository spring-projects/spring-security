/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.authorization;

import java.util.List;

import org.junit.jupiter.api.Test;

import org.springframework.security.core.authority.FactorGrantedAuthority;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

/**
 * Test {@link MapRequiredAuthoritiesRepository}.
 *
 * @author Rob Winch
 * @since 7.0
 */
class MapRequiredAuthoritiesRepositoryTests {

	private MapRequiredAuthoritiesRepository repository = new MapRequiredAuthoritiesRepository();

	private String username = "user";

	private List<String> authorities = List.of(FactorGrantedAuthority.PASSWORD_AUTHORITY,
			FactorGrantedAuthority.OTT_AUTHORITY);

	@Test
	void workflow() {
		this.repository.saveRequiredAuthorities(this.username, this.authorities);
		assertThat(this.repository.findRequiredAuthorities(this.username))
			.containsExactlyInAnyOrderElementsOf(this.authorities);
		List<String> otherAuthorities = List.of(FactorGrantedAuthority.PASSWORD_AUTHORITY,
				FactorGrantedAuthority.WEBAUTHN_AUTHORITY);
		this.repository.saveRequiredAuthorities(this.username, otherAuthorities);
		assertThat(this.repository.findRequiredAuthorities(this.username))
			.containsExactlyInAnyOrderElementsOf(otherAuthorities);
		this.repository.deleteRequiredAuthorities(this.username);
		assertThat(this.repository.findRequiredAuthorities(this.username)).isEmpty();
	}

	@Test
	void findRequiredAuthoritiesWhenNullUsernameThenThrowsIllegalArgumentException() {
		assertThatIllegalArgumentException().isThrownBy(() -> this.repository.findRequiredAuthorities(null));
	}

	@Test
	void findRequiredAuthoritiesWhenEmptyUsernameThenThrowsIllegalArgumentException() {
		assertThatIllegalArgumentException().isThrownBy(() -> this.repository.findRequiredAuthorities(""));
	}

	@Test
	void saveRequiredAuthoritiesWhenNullUsernameThenThrowsIllegalArgumentException() {
		assertThatIllegalArgumentException()
			.isThrownBy(() -> this.repository.saveRequiredAuthorities(null, this.authorities));
	}

	@Test
	void saveRequiredAuthoritiesWhenEmptyUsernameThenThrowsIllegalArgumentException() {
		assertThatIllegalArgumentException()
			.isThrownBy(() -> this.repository.saveRequiredAuthorities("", this.authorities));
	}

	@Test
	void saveRequiredAuthoritiesWhenNullAuthoritiesThenThrowsIllegalArgumentException() {
		assertThatIllegalArgumentException()
			.isThrownBy(() -> this.repository.saveRequiredAuthorities(this.username, null));
	}

	@Test
	void deleteRequiredAuthoritiesWhenNullUsernameThenThrowsIllegalArgumentException() {
		assertThatIllegalArgumentException().isThrownBy(() -> this.repository.deleteRequiredAuthorities(null));
	}

	@Test
	void deleteRequiredAuthoritiesWhenEmptyUsernameThenThrowsIllegalArgumentException() {
		assertThatIllegalArgumentException().isThrownBy(() -> this.repository.deleteRequiredAuthorities(""));
	}

}
