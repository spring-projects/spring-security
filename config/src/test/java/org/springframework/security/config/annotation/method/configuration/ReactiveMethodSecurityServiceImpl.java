/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.config.annotation.method.configuration;

import java.util.List;

import reactor.core.publisher.Mono;

import org.springframework.security.authorization.AuthorizationDecision;
import org.springframework.security.authorization.AuthorizationDeniedException;

public class ReactiveMethodSecurityServiceImpl implements ReactiveMethodSecurityService {

	@Override
	public Mono<String> preAuthorizeUser() {
		return Mono.just("user");
	}

	@Override
	public Mono<String> preAuthorizeAdmin() {
		return Mono.just("admin");
	}

	@Override
	public Mono<String> preAuthorizeGetCardNumberIfAdmin(String cardNumber) {
		return Mono.just(cardNumber);
	}

	@Override
	public Mono<String> preAuthorizeWithHandlerChildGetCardNumberIfAdmin(String cardNumber) {
		return Mono.just(cardNumber);
	}

	@Override
	public Mono<String> preAuthorizeThrowAccessDeniedManually() {
		return Mono.error(new AuthorizationDeniedException("Access Denied", new AuthorizationDecision(false)));
	}

	@Override
	public Mono<String> postAuthorizeGetCardNumberIfAdmin(String cardNumber) {
		return Mono.just(cardNumber);
	}

	@Override
	public Mono<String> postAuthorizeThrowAccessDeniedManually() {
		return Mono.error(new AuthorizationDeniedException("Access Denied", new AuthorizationDecision(false)));
	}

	@Override
	public Mono<String> preAuthorizeDeniedMethodWithMaskAnnotation() {
		return Mono.just("ok");
	}

	@Override
	public Mono<String> preAuthorizeDeniedMethodWithNoMaskAnnotation() {
		return Mono.just("ok");
	}

	@Override
	public Mono<String> postAuthorizeDeniedWithNullDenied() {
		return Mono.just("ok");
	}

	@Override
	public Mono<String> postAuthorizeDeniedMethodWithMaskAnnotation() {
		return Mono.just("ok");
	}

	@Override
	public Mono<String> postAuthorizeDeniedMethodWithNoMaskAnnotation() {
		return Mono.just("ok");
	}

	@Override
	public Mono<String> preAuthorizeWithMaskAnnotationUsingBean() {
		return Mono.just("ok");
	}

	@Override
	public Mono<String> postAuthorizeWithMaskAnnotationUsingBean() {
		return Mono.just("ok");
	}

	@Override
	public Mono<String> checkCustomResult(boolean result) {
		return Mono.just("ok");
	}

	@Override
	public Mono<String> checkCustomManager(long id) {
		return Mono.just("ok");
	}

	@Override
	public Mono<String> preAuthorizeHasPermission(String kgName) {
		return Mono.just("ok");
	}

	@Override
	public Mono<List<String>> manyAnnotations(Mono<List<String>> array) {
		return array;
	}

}
