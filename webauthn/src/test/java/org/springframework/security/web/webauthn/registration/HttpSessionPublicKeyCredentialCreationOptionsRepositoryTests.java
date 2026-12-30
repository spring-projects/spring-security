/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.webauthn.registration;

import org.junit.jupiter.api.Test;

import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialCreationOptions;
import org.springframework.security.web.webauthn.api.TestPublicKeyCredentialCreationOptions;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests for
 * {@link org.springframework.security.web.webauthn.authentication.HttpSessionPublicKeyCredentialRequestOptionsRepository}.
 *
 * @author Rob Winch
 * @since 6.4
 */
class HttpSessionPublicKeyCredentialCreationOptionsRepositoryTests {

	private HttpSessionPublicKeyCredentialCreationOptionsRepository repository = new HttpSessionPublicKeyCredentialCreationOptionsRepository();

	private MockHttpServletRequest request = new MockHttpServletRequest();

	private MockHttpServletResponse response = new MockHttpServletResponse();

	@Test
	void integrationTests() {
		PublicKeyCredentialCreationOptions expected = TestPublicKeyCredentialCreationOptions
			.createPublicKeyCredentialCreationOptions()
			.build();
		this.repository.save(this.request, this.response, expected);
		Object attrValue = this.request.getSession()
			.getAttribute(HttpSessionPublicKeyCredentialCreationOptionsRepository.DEFAULT_ATTR_NAME);
		assertThat(attrValue).isEqualTo(expected);
		PublicKeyCredentialCreationOptions loadOptions = this.repository.load(this.request);
		assertThat(loadOptions).isEqualTo(expected);

		this.repository.save(this.request, this.response, null);

		Object attrValueAfterRemoval = this.request.getSession()
			.getAttribute(HttpSessionPublicKeyCredentialCreationOptionsRepository.DEFAULT_ATTR_NAME);
		assertThat(attrValueAfterRemoval).isNull();
		assertThat(this.request.getSession().getAttributeNames())
			.doesNotHaveToString(HttpSessionPublicKeyCredentialCreationOptionsRepository.DEFAULT_ATTR_NAME);
		PublicKeyCredentialCreationOptions loadOptionsAfterRemoval = this.repository.load(this.request);
		assertThat(loadOptionsAfterRemoval).isNull();
	}

	@Test
	void loadWhenNullSessionThenDoesNotCreate() {
		PublicKeyCredentialCreationOptions options = this.repository.load(this.request);
		assertThat(options).isNull();
		assertThat(this.request.getSession(false)).isNull();
	}

	@Test
	void saveWhenSetAttrThenCustomAttr() {
		PublicKeyCredentialCreationOptions expected = TestPublicKeyCredentialCreationOptions
			.createPublicKeyCredentialCreationOptions()
			.build();
		String customAttr = "custom-attr";
		this.repository.setAttrName(customAttr);
		this.repository.save(this.request, this.response, expected);
		assertThat(this.request.getSession().getAttribute(customAttr)).isEqualTo(expected);
	}

	@Test
	void loadWhenSetAttrThenCustomAttr() {
		PublicKeyCredentialCreationOptions expected = TestPublicKeyCredentialCreationOptions
			.createPublicKeyCredentialCreationOptions()
			.build();
		String customAttr = "custom-attr";
		this.repository.setAttrName(customAttr);
		this.request.getSession().setAttribute(customAttr, expected);
		PublicKeyCredentialCreationOptions actual = this.repository.load(this.request);
		assertThat(actual).isEqualTo(expected);
	}

}
