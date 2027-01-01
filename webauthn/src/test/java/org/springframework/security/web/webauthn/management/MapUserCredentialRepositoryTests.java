/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.webauthn.management;

import java.time.Instant;

import org.junit.jupiter.api.Test;

import org.springframework.security.web.webauthn.api.CredentialRecord;
import org.springframework.security.web.webauthn.api.ImmutableCredentialRecord;
import org.springframework.security.web.webauthn.api.TestBytes;
import org.springframework.security.web.webauthn.api.TestCredentialRecords;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.assertj.core.api.Assertions.assertThatNoException;

/**
 * Tests for {@link MapUserCredentialRepository}
 *
 * @author Rob Winch
 * @since 6.4
 */
class MapUserCredentialRepositoryTests {

	private final MapUserCredentialRepository userCredentials = new MapUserCredentialRepository();

	@Test
	void findByUserIdWhenNotFoundThenEmpty() {
		assertThat(this.userCredentials.findByUserId(TestBytes.get())).isEmpty();
	}

	@Test
	void findByUserIdWhenNullIdThenIllegalArgumentException() {
		assertThatIllegalArgumentException().isThrownBy(() -> this.userCredentials.findByUserId(null));
	}

	@Test
	void findByCredentialIdWhenIdNullThenIllegalArgumentException() {
		assertThatIllegalArgumentException().isThrownBy(() -> this.userCredentials.findByCredentialId(null));
	}

	@Test
	void findByCredentialIdWhenNotFoundThenIllegalArgumentException() {
		assertThat(this.userCredentials.findByCredentialId(TestBytes.get())).isNull();
	}

	@Test
	void deleteWhenCredentialNotFoundThenNoException() {
		ImmutableCredentialRecord credentialRecord = TestCredentialRecords.userCredential().build();
		assertThatNoException().isThrownBy(() -> this.userCredentials.delete(credentialRecord.getCredentialId()));
	}

	@Test
	void deleteWhenNullIdThenIllegalArgumentException() {
		assertThatIllegalArgumentException().isThrownBy(() -> this.userCredentials.delete(null));
	}

	@Test
	void saveThenFound() {
		ImmutableCredentialRecord credentialRecord = TestCredentialRecords.userCredential().build();
		this.userCredentials.save(credentialRecord);
		assertThat(this.userCredentials.findByCredentialId(credentialRecord.getCredentialId()))
			.isEqualTo(credentialRecord);
		assertThat(this.userCredentials.findByUserId(credentialRecord.getUserEntityUserId()))
			.containsOnly(credentialRecord);
	}

	@Test
	void saveWhenNullThenIllegalArgumentException() {
		assertThatIllegalArgumentException().isThrownBy(() -> this.userCredentials.save(null));
	}

	@Test
	void saveAndDeleteThenNotFound() {
		ImmutableCredentialRecord credentialRecord = TestCredentialRecords.userCredential().build();
		this.userCredentials.save(credentialRecord);
		this.userCredentials.delete(credentialRecord.getCredentialId());
		assertThat(this.userCredentials.findByCredentialId(credentialRecord.getCredentialId())).isNull();
		assertThat(this.userCredentials.findByUserId(credentialRecord.getUserEntityUserId())).isEmpty();
	}

	@Test
	void saveWhenUpdateThenUpdated() {
		ImmutableCredentialRecord credentialRecord = TestCredentialRecords.userCredential().build();
		this.userCredentials.save(credentialRecord);
		Instant updatedLastUsed = credentialRecord.getLastUsed().plusSeconds(120);
		CredentialRecord updatedCredentialRecord = ImmutableCredentialRecord.fromCredentialRecord(credentialRecord)
			.lastUsed(updatedLastUsed)
			.build();
		this.userCredentials.save(updatedCredentialRecord);
		assertThat(this.userCredentials.findByCredentialId(credentialRecord.getCredentialId()))
			.isEqualTo(updatedCredentialRecord);
		assertThat(this.userCredentials.findByUserId(credentialRecord.getUserEntityUserId()))
			.containsOnly(updatedCredentialRecord);
	}

	@Test
	void saveWhenSameUserThenUpdated() {
		ImmutableCredentialRecord credentialRecord = TestCredentialRecords.userCredential().build();
		this.userCredentials.save(credentialRecord);
		CredentialRecord newCredentialRecord = ImmutableCredentialRecord.fromCredentialRecord(credentialRecord)
			.credentialId(TestBytes.get())
			.build();
		this.userCredentials.save(newCredentialRecord);
		assertThat(this.userCredentials.findByCredentialId(credentialRecord.getCredentialId()))
			.isEqualTo(credentialRecord);
		assertThat(this.userCredentials.findByCredentialId(newCredentialRecord.getCredentialId()))
			.isEqualTo(newCredentialRecord);
		assertThat(this.userCredentials.findByUserId(credentialRecord.getUserEntityUserId()))
			.containsOnly(credentialRecord, newCredentialRecord);
	}

	@Test
	void saveWhenDifferentUserThenNewEntryAdded() {
		ImmutableCredentialRecord credentialRecord = TestCredentialRecords.userCredential().build();
		this.userCredentials.save(credentialRecord);
		CredentialRecord newCredentialRecord = ImmutableCredentialRecord.fromCredentialRecord(credentialRecord)
			.userEntityUserId(TestBytes.get())
			.credentialId(TestBytes.get())
			.build();
		this.userCredentials.save(newCredentialRecord);
		assertThat(this.userCredentials.findByCredentialId(credentialRecord.getCredentialId()))
			.isEqualTo(credentialRecord);
		assertThat(this.userCredentials.findByCredentialId(newCredentialRecord.getCredentialId()))
			.isEqualTo(newCredentialRecord);
		assertThat(this.userCredentials.findByUserId(credentialRecord.getUserEntityUserId()))
			.containsOnly(credentialRecord);
		assertThat(this.userCredentials.findByUserId(newCredentialRecord.getUserEntityUserId()))
			.containsOnly(newCredentialRecord);
	}

	@Test
	void saveWhenCredentialIdReassignedThenPreviousUserNoLongerHasCredential() {
		ImmutableCredentialRecord credentialRecord = TestCredentialRecords.userCredential().build();
		this.userCredentials.save(credentialRecord);
		CredentialRecord reassignedCredentialRecord = ImmutableCredentialRecord.fromCredentialRecord(credentialRecord)
			.userEntityUserId(TestBytes.get())
			.build();
		this.userCredentials.save(reassignedCredentialRecord);
		assertThat(this.userCredentials.findByCredentialId(credentialRecord.getCredentialId()))
			.isEqualTo(reassignedCredentialRecord);
		assertThat(this.userCredentials.findByUserId(credentialRecord.getUserEntityUserId())).isEmpty();
		assertThat(this.userCredentials.findByUserId(reassignedCredentialRecord.getUserEntityUserId()))
			.containsOnly(reassignedCredentialRecord);
	}

	@Test
	void deleteWhenCredentialIdReassignedThenNoStaleEntryForPreviousUser() {
		ImmutableCredentialRecord credentialRecord = TestCredentialRecords.userCredential().build();
		this.userCredentials.save(credentialRecord);
		CredentialRecord reassignedCredentialRecord = ImmutableCredentialRecord.fromCredentialRecord(credentialRecord)
			.userEntityUserId(TestBytes.get())
			.build();
		this.userCredentials.save(reassignedCredentialRecord);
		this.userCredentials.delete(credentialRecord.getCredentialId());
		assertThat(this.userCredentials.findByCredentialId(credentialRecord.getCredentialId())).isNull();
		assertThat(this.userCredentials.findByUserId(credentialRecord.getUserEntityUserId())).isEmpty();
		assertThat(this.userCredentials.findByUserId(reassignedCredentialRecord.getUserEntityUserId())).isEmpty();
	}

}
