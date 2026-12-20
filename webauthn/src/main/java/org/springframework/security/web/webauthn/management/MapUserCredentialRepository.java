/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.webauthn.management;

import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

import org.jspecify.annotations.Nullable;

import org.springframework.security.web.webauthn.api.Bytes;
import org.springframework.security.web.webauthn.api.CredentialRecord;
import org.springframework.util.Assert;

/**
 * A {@link Map} based implementation of {@link UserCredentialRepository}.
 *
 * @author Rob Winch
 * @since 6.4
 */
public class MapUserCredentialRepository implements UserCredentialRepository {

	private final Map<Bytes, CredentialRecord> credentialIdToUserCredential = new HashMap<>();

	private final Map<Bytes, Set<Bytes>> userEntityIdToUserCredentialIds = new HashMap<>();

	@Override
	public void delete(Bytes credentialId) {
		Assert.notNull(credentialId, "credentialId cannot be null");
		CredentialRecord credentialRecord = this.credentialIdToUserCredential.remove(credentialId);
		if (credentialRecord != null) {
			Set<Bytes> credentialIds = this.userEntityIdToUserCredentialIds.get(credentialRecord.getUserEntityUserId());
			if (credentialIds != null) {
				credentialIds.remove(credentialId);
			}
		}
	}

	@Override
	public void save(CredentialRecord credentialRecord) {
		Assert.notNull(credentialRecord, "credentialRecord cannot be null");
		Bytes credentialId = credentialRecord.getCredentialId();
		CredentialRecord previous = this.credentialIdToUserCredential.put(credentialId, credentialRecord);
		if (previous != null) {
			Set<Bytes> previousIds = this.userEntityIdToUserCredentialIds.get(previous.getUserEntityUserId());
			if (previousIds != null) {
				previousIds.remove(credentialId);
			}
		}
		this.userEntityIdToUserCredentialIds
			.computeIfAbsent(credentialRecord.getUserEntityUserId(), (id) -> new HashSet<>())
			.add(credentialId);
	}

	@Override
	public @Nullable CredentialRecord findByCredentialId(Bytes credentialId) {
		Assert.notNull(credentialId, "credentialId cannot be null");
		return this.credentialIdToUserCredential.get(credentialId);
	}

	@Override
	public List<CredentialRecord> findByUserId(Bytes userId) {
		Assert.notNull(userId, "userId cannot be null");
		Set<Bytes> credentialIds = this.userEntityIdToUserCredentialIds.getOrDefault(userId, Collections.emptySet());
		return credentialIds.stream().map(this::findByCredentialId).collect(Collectors.toUnmodifiableList());
	}

}
