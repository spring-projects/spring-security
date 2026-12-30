/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.integration;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.integration.multiannotation.MultiAnnotationService;
import org.springframework.security.integration.multiannotation.PreAuthorizeService;
import org.springframework.security.integration.multiannotation.SecuredService;
import org.springframework.test.context.ContextConfiguration;
import org.springframework.test.context.junit.jupiter.SpringExtension;

import static org.assertj.core.api.Assertions.assertThatExceptionOfType;

/**
 * Integration tests for services secured with multiple, differing security annotations.
 *
 * @author Luke Taylor
 */
@ContextConfiguration(locations = { "/multi-sec-annotation-app-context.xml" })
@ExtendWith(SpringExtension.class)
public class MultiAnnotationTests {

	private final TestingAuthenticationToken joe_a = new TestingAuthenticationToken("joe", "pass", "ROLE_A");

	private final TestingAuthenticationToken joe_b = new TestingAuthenticationToken("joe", "pass", "ROLE_B");

	@Autowired
	MultiAnnotationService service;

	@Autowired
	PreAuthorizeService preService;

	@Autowired
	SecuredService secService;

	@AfterEach
	@BeforeEach
	public void clearContext() {
		SecurityContextHolder.clearContext();
	}

	@Test
	public void preAuthorizeDeniedIsDenied() {
		SecurityContextHolder.getContext().setAuthentication(this.joe_a);
		assertThatExceptionOfType(AccessDeniedException.class).isThrownBy(this.service::preAuthorizeDenyAllMethod);
	}

	@Test
	public void preAuthorizeRoleAIsDeniedIfRoleMissing() {
		SecurityContextHolder.getContext().setAuthentication(this.joe_b);
		assertThatExceptionOfType(AccessDeniedException.class).isThrownBy(this.service::preAuthorizeHasRoleAMethod);
	}

	@Test
	public void preAuthorizeRoleAIsAllowedIfRolePresent() {
		SecurityContextHolder.getContext().setAuthentication(this.joe_a);
		this.service.preAuthorizeHasRoleAMethod();
	}

	@Test
	public void securedAnonymousIsAllowed() {
		SecurityContextHolder.getContext().setAuthentication(this.joe_a);
		this.service.securedAnonymousMethod();
	}

	@Test
	public void securedRoleAIsDeniedIfRoleMissing() {
		SecurityContextHolder.getContext().setAuthentication(this.joe_b);
		assertThatExceptionOfType(AccessDeniedException.class).isThrownBy(this.service::securedRoleAMethod);
	}

	@Test
	public void securedRoleAIsAllowedIfRolePresent() {
		SecurityContextHolder.getContext().setAuthentication(this.joe_a);
		this.service.securedRoleAMethod();
	}

	@Test
	public void preAuthorizedOnlyServiceDeniesIfRoleMissing() {
		SecurityContextHolder.getContext().setAuthentication(this.joe_b);
		assertThatExceptionOfType(AccessDeniedException.class).isThrownBy(this.preService::preAuthorizedMethod);
	}

	@Test
	public void securedOnlyRoleAServiceDeniesIfRoleMissing() {
		SecurityContextHolder.getContext().setAuthentication(this.joe_b);
		assertThatExceptionOfType(AccessDeniedException.class).isThrownBy(this.secService::securedMethod);
	}

}
