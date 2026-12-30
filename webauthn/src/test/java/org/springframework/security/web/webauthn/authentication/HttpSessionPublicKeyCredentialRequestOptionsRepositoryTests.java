/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.webauthn.authentication;

import org.junit.jupiter.api.Test;

import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialRequestOptions;
import org.springframework.security.web.webauthn.api.TestPublicKeyCredentialRequestOptions;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests for {@link HttpSessionPublicKeyCredentialRequestOptionsRepository}.
 *
 * @author Rob Winch
 * @since 6.4
 */
class HttpSessionPublicKeyCredentialRequestOptionsRepositoryTests {

	private HttpSessionPublicKeyCredentialRequestOptionsRepository repository = new HttpSessionPublicKeyCredentialRequestOptionsRepository();

	private MockHttpServletRequest request = new MockHttpServletRequest();

	private MockHttpServletResponse response = new MockHttpServletResponse();

	@Test
	void integrationTests() {
		PublicKeyCredentialRequestOptions expected = TestPublicKeyCredentialRequestOptions.create().build();
		this.repository.save(this.request, this.response, expected);
		Object attrValue = this.request.getSession()
			.getAttribute(HttpSessionPublicKeyCredentialRequestOptionsRepository.DEFAULT_ATTR_NAME);
		assertThat(attrValue).isEqualTo(expected);
		PublicKeyCredentialRequestOptions loadOptions = this.repository.load(this.request);
		assertThat(loadOptions).isEqualTo(expected);

		this.repository.save(this.request, this.response, null);

		Object attrValueAfterRemoval = this.request.getSession()
			.getAttribute(HttpSessionPublicKeyCredentialRequestOptionsRepository.DEFAULT_ATTR_NAME);
		assertThat(attrValueAfterRemoval).isNull();
		assertThat(this.request.getSession().getAttributeNames())
			.doesNotHaveToString(HttpSessionPublicKeyCredentialRequestOptionsRepository.DEFAULT_ATTR_NAME);
		PublicKeyCredentialRequestOptions loadOptionsAfterRemoval = this.repository.load(this.request);
		assertThat(loadOptionsAfterRemoval).isNull();
	}

	@Test
	void loadWhenNullSessionThenDoesNotCreate() {
		PublicKeyCredentialRequestOptions options = this.repository.load(this.request);
		assertThat(options).isNull();
		assertThat(this.request.getSession(false)).isNull();
	}

	@Test
	void saveWhenSetAttrThenCustomAttr() {
		PublicKeyCredentialRequestOptions expected = TestPublicKeyCredentialRequestOptions.create().build();
		String customAttr = "custom-attr";
		this.repository.setAttrName(customAttr);
		this.repository.save(this.request, this.response, expected);
		assertThat(this.request.getSession().getAttribute(customAttr)).isEqualTo(expected);
	}

	@Test
	void loadWhenSetAttrThenCustomAttr() {
		PublicKeyCredentialRequestOptions expected = TestPublicKeyCredentialRequestOptions.create().build();
		String customAttr = "custom-attr";
		this.repository.setAttrName(customAttr);
		this.request.getSession().setAttribute(customAttr, expected);
		PublicKeyCredentialRequestOptions actual = this.repository.load(this.request);
		assertThat(actual).isEqualTo(expected);
	}

}
