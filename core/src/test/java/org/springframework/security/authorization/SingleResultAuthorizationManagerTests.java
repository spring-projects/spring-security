/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.authorization;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

/**
 * Tests for {@link SingleResultAuthorizationManager}.
 *
 * @author Max Batischev
 */
public class SingleResultAuthorizationManagerTests {

	private SingleResultAuthorizationManager<?> manager;

	@Test
	void authorizeWhenManagerWithGrantedAuthorizationResultIsCreatedThenAuthorizes() {
		this.manager = new SingleResultAuthorizationManager<>(new AuthorizationDecision(true));

		AuthorizationResult result = this.manager.authorize(null, null);

		assertThat(result.isGranted()).isTrue();
	}

	@Test
	void checkWhenManagerWithGrantedDecisionIsCreatedThenAuthorizes() {
		this.manager = new SingleResultAuthorizationManager<>(new AuthorizationDecision(true));

		AuthorizationResult result = this.manager.authorize(null, null);

		assertThat(result.isGranted()).isTrue();
	}

	@Test
	void checkWhenManagerWithGrantedCustomAuthorizationResultIsCreatedThenFails() {
		this.manager = new SingleResultAuthorizationManager<>((AuthorizationResult) () -> true);

		assertThatIllegalArgumentException().isThrownBy(() -> this.manager.authorize(null, null));
	}

	@Test
	void authorizeWhenPermitManagerUsesThenAuthorize() {
		AuthorizationResult result = SingleResultAuthorizationManager.permitAll().authorize(null, null);

		assertThat(result.isGranted()).isTrue();
	}

	@Test
	void authorizeWhenDenyManagerUsesThenDeny() {
		AuthorizationResult result = SingleResultAuthorizationManager.denyAll().authorize(null, null);

		assertThat(result.isGranted()).isFalse();
	}

	@Test
	void constructWhenNullResultIsPresentThenFails() {
		assertThatIllegalArgumentException().isThrownBy(() -> new SingleResultAuthorizationManager<>(null));
	}

	@Test
	void toStringWhenPermitAllThenGranted() {
		assertThat(SingleResultAuthorizationManager.permitAll())
			.hasToString("SingleResultAuthorizationManager[granted=true]");
	}

	@Test
	void toStringWhenDenyAllThenNotGranted() {
		assertThat(SingleResultAuthorizationManager.denyAll())
			.hasToString("SingleResultAuthorizationManager[granted=false]");
	}

}
