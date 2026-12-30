/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.test.web.servlet.request;

import java.security.cert.X509Certificate;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import org.springframework.mock.web.MockHttpServletRequest;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.x509;

@ExtendWith(MockitoExtension.class)
public class SecurityMockMvcRequestPostProcessorsCertificateTests {

	@Mock
	private X509Certificate certificate;

	private MockHttpServletRequest request;

	@BeforeEach
	public void setup() {
		this.request = new MockHttpServletRequest();
	}

	@Test
	public void x509SingleCertificate() {
		MockHttpServletRequest postProcessedRequest = x509(this.certificate).postProcessRequest(this.request);
		X509Certificate[] certificates = (X509Certificate[]) postProcessedRequest
			.getAttribute("jakarta.servlet.request.X509Certificate");
		assertThat(certificates).containsOnly(this.certificate);
	}

	@Test
	public void x509ResourceName() throws Exception {
		MockHttpServletRequest postProcessedRequest = x509("rod.cer").postProcessRequest(this.request);
		X509Certificate[] certificates = (X509Certificate[]) postProcessedRequest
			.getAttribute("jakarta.servlet.request.X509Certificate");
		assertThat(certificates).hasSize(1);
		assertThat(certificates[0].getSubjectDN().getName())
			.isEqualTo("CN=rod, OU=Spring Security, O=Spring Framework");
	}

}
