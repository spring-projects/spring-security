/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.webauthn.management;

import java.util.List;

import org.jspecify.annotations.Nullable;

import org.springframework.security.web.webauthn.api.Bytes;
import org.springframework.security.web.webauthn.api.CredentialRecord;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialUserEntity;

/**
 * A repository for managing {@link CredentialRecord}s associated to a user.
 *
 * @author Rob Winch
 * @since 6.4
 */
public interface UserCredentialRepository {

	/**
	 * Deletes an entry by credential id.
	 * @param credentialId {@link CredentialRecord#getCredentialId()}
	 */
	void delete(Bytes credentialId);

	/**
	 * Saves a {@link CredentialRecord}.
	 * @param credentialRecord the {@link CredentialRecord} to save.
	 */
	void save(CredentialRecord credentialRecord);

	/**
	 * Finds an entry by credential id.
	 * @param credentialId {@link CredentialRecord#getCredentialId()}
	 * @return the {@link CredentialRecord} or null if not found.
	 */
	@Nullable CredentialRecord findByCredentialId(Bytes credentialId);

	/**
	 * Finds all {@link CredentialRecord} instances for a specific user.
	 * @param userId the {@link PublicKeyCredentialUserEntity#getId()} to search for a
	 * user.
	 * @return all {@link CredentialRecord} instances for a specific user or empty if no
	 * results found. Never null.
	 * @see PublicKeyCredentialUserEntityRepository
	 */
	List<CredentialRecord> findByUserId(Bytes userId);

}
