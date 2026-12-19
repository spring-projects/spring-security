/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.config.method;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.test.context.ContextConfiguration;
import org.springframework.test.context.junit.jupiter.SpringExtension;

import static org.assertj.core.api.Assertions.assertThatExceptionOfType;

/**
 * @author Rob Winch
 *
 */
@ExtendWith(SpringExtension.class)
@ContextConfiguration
public class PreAuthorizeTests {

	@Autowired
	PreAuthorizeServiceImpl service;

	@AfterEach
	public void cleanup() {
		SecurityContextHolder.clearContext();
	}

	@Test
	public void preAuthorizeAdminRoleDenied() {
		SecurityContextHolder.getContext()
			.setAuthentication(new TestingAuthenticationToken("user", "pass", "ROLE_USER"));
		assertThatExceptionOfType(AccessDeniedException.class).isThrownBy(this.service::preAuthorizeAdminRole);
	}

	@Test
	public void preAuthorizeAdminRoleGranted() {
		SecurityContextHolder.getContext()
			.setAuthentication(new TestingAuthenticationToken("user", "pass", "ROLE_ADMIN"));
		this.service.preAuthorizeAdminRole();
	}

	@Test
	public void preAuthorizeContactPermissionGranted() {
		SecurityContextHolder.getContext()
			.setAuthentication(new TestingAuthenticationToken("user", "pass", "ROLE_ADMIN"));
		this.service.contactPermission(new Contact("user"));
	}

	@Test
	public void preAuthorizeContactPermissionDenied() {
		SecurityContextHolder.getContext()
			.setAuthentication(new TestingAuthenticationToken("user", "pass", "ROLE_ADMIN"));
		assertThatExceptionOfType(AccessDeniedException.class)
			.isThrownBy(() -> this.service.contactPermission(new Contact("admin")));
	}

}
