/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.server.header;

import org.junit.jupiter.api.Test;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;
import org.springframework.security.crypto.keygen.KeyGenerators;
import org.springframework.security.crypto.keygen.StringKeyGenerator;
import org.springframework.security.web.header.ContentSecurityPolicyNonce;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.server.WebFilter;
import org.springframework.web.server.WebFilterChain;

import static org.assertj.core.api.Assertions.as;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.assertj.core.api.InstanceOfAssertFactories.STRING;
import static org.mockito.BDDMockito.given;
import static org.mockito.BDDMockito.then;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;

/**
 * @author Ziqin Wang
 */
class ContentSecurityPolicyNonceGeneratingWebFilterTests {

	private static final String DEFAULT_ATTRIBUTE_NAME = "_csp";

	private static final int MIN_STRENGTH_IN_BYTE = 16;

	@Test
	void attributeShouldBeAddedAndNonceIsLongEnoughBase64ByDefault() {
		ServerWebExchange exchange = MockServerWebExchange.from(MockServerHttpRequest.get("/"));
		WebFilterChain chain = mock();
		given(chain.filter(exchange)).willReturn(Mono.empty());

		WebFilter filter = new ContentSecurityPolicyNonceGeneratingWebFilter();
		StepVerifier.create(filter.filter(exchange, chain)).verifyComplete();
		Mono<ContentSecurityPolicyNonce> internalDeferredNonce = exchange
			.getRequiredAttribute(ContentSecurityPolicyNonce.class.getName());
		ContentSecurityPolicyNonce deferredNonce = exchange.getRequiredAttribute(DEFAULT_ATTRIBUTE_NAME);

		int minExpectedLength = (int) Math.ceil(4.0 / 3 * MIN_STRENGTH_IN_BYTE);
		StepVerifier.create(internalDeferredNonce)
			.assertNext((nonce) -> assertThat(nonce).extracting(ContentSecurityPolicyNonce::getNonce, as(STRING))
				.isBase64()
				.hasSizeGreaterThanOrEqualTo(minExpectedLength))
			.verifyComplete();
		assertThat(deferredNonce).extracting(ContentSecurityPolicyNonce::getNonce, as(STRING))
			.isBase64()
			.hasSizeGreaterThanOrEqualTo(minExpectedLength);
		then(chain).should().filter(exchange);
	}

	@Test
	void customAttributeNameIsUsed() {
		ServerWebExchange exchange = MockServerWebExchange.from(MockServerHttpRequest.get("/"));
		WebFilterChain chain = mock();
		given(chain.filter(exchange)).willReturn(Mono.empty());
		String customAttributeName = "TEST_NONCE_ATTR";

		var filter = new ContentSecurityPolicyNonceGeneratingWebFilter();
		filter.setAttributeName(customAttributeName);
		StepVerifier.create(filter.filter(exchange, chain)).verifyComplete();
		Mono<ContentSecurityPolicyNonce> internalDeferredNonce = exchange
			.getRequiredAttribute(ContentSecurityPolicyNonce.class.getName());
		ContentSecurityPolicyNonce deferredNonce = exchange.getRequiredAttribute(customAttributeName);

		StepVerifier.create(internalDeferredNonce)
			.assertNext((nonce) -> assertThat(nonce).extracting(ContentSecurityPolicyNonce::getNonce, as(STRING))
				.isBase64())
			.verifyComplete();
		assertThat(deferredNonce).extracting(ContentSecurityPolicyNonce::getNonce, as(STRING)).isBase64();
		then(chain).should().filter(exchange);
	}

	@Test
	void customNonceGeneratorIsUsed() {
		ServerWebExchange exchange = MockServerWebExchange.from(MockServerHttpRequest.get("/"));
		WebFilterChain chain = mock();
		given(chain.filter(exchange)).willReturn(Mono.empty());
		String nonce = KeyGenerators.string().generateKey();
		StringKeyGenerator nonceGenerator = mock();
		given(nonceGenerator.generateKey()).willReturn(nonce);

		WebFilter filter = new ContentSecurityPolicyNonceGeneratingWebFilter(nonceGenerator);
		StepVerifier.create(filter.filter(exchange, chain)).verifyComplete();
		Mono<ContentSecurityPolicyNonce> internalDeferredNonce = exchange
			.getRequiredAttribute(ContentSecurityPolicyNonce.class.getName());
		ContentSecurityPolicyNonce deferredNonce = exchange.getRequiredAttribute(DEFAULT_ATTRIBUTE_NAME);

		StepVerifier.create(internalDeferredNonce)
			.expectNextMatches((cspNonce) -> cspNonce.getNonce().equals(nonce))
			.verifyComplete();
		assertThat(deferredNonce.getNonce()).isEqualTo(nonce);
		then(nonceGenerator).should().generateKey();
	}

	@Test
	void nonceIsNotGeneratedUntilRequested() {
		ServerWebExchange exchange = MockServerWebExchange.from(MockServerHttpRequest.get("/"));
		WebFilterChain chain = mock();
		given(chain.filter(exchange)).willReturn(Mono.empty());
		StringKeyGenerator nonceGenerator = mock();
		given(nonceGenerator.generateKey()).willReturn("nonce");

		WebFilter filter = new ContentSecurityPolicyNonceGeneratingWebFilter(nonceGenerator);
		StepVerifier.create(filter.filter(exchange, chain)).verifyComplete();
		then(nonceGenerator).shouldHaveNoInteractions();

		ContentSecurityPolicyNonce deferredNonce = exchange.getRequiredAttribute(DEFAULT_ATTRIBUTE_NAME);
		assertThat(deferredNonce.getNonce()).isEqualTo("nonce");
		assertThat(deferredNonce.getNonce()).isEqualTo("nonce");
		then(nonceGenerator).should(times(1)).generateKey();
	}

	@Test
	void internalAndPublicAttributesShareTheSameNonce() {
		ServerWebExchange exchange = MockServerWebExchange.from(MockServerHttpRequest.get("/"));
		WebFilterChain chain = mock();
		given(chain.filter(exchange)).willReturn(Mono.empty());

		WebFilter filter = new ContentSecurityPolicyNonceGeneratingWebFilter();
		StepVerifier.create(filter.filter(exchange, chain)).verifyComplete();
		Mono<ContentSecurityPolicyNonce> internalDeferredNonce = exchange
			.getRequiredAttribute(ContentSecurityPolicyNonce.class.getName());
		ContentSecurityPolicyNonce deferredNonce = exchange.getRequiredAttribute(DEFAULT_ATTRIBUTE_NAME);

		StepVerifier.create(internalDeferredNonce)
			.assertNext((nonce) -> assertThat(nonce.getNonce()).isEqualTo(deferredNonce.getNonce()))
			.verifyComplete();
	}

	@Test
	void illegalConstructorArgumentIsRejected() {
		assertThatIllegalArgumentException().isThrownBy(() -> new ContentSecurityPolicyNonceGeneratingWebFilter(null))
			.withMessage("NonceGenerator must not be null");
	}

	@Test
	void illegalSetterArgumentsAreRejected() {
		var filter = new ContentSecurityPolicyNonceGeneratingWebFilter();
		assertThatIllegalArgumentException().isThrownBy(() -> filter.setAttributeName(null))
			.withMessage("AttributeName must not be null or empty");
		assertThatIllegalArgumentException().isThrownBy(() -> filter.setAttributeName(""))
			.withMessage("AttributeName must not be null or empty");
	}

}
