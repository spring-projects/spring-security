/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.authentication.preauth.x509;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

/**
 * Tests for {@link SubjectX500PrincipalExtractor}.
 *
 * @author Max Batischev
 */
public class SubjectX500PrincipalExtractorTests {

	private final SubjectX500PrincipalExtractor extractor = new SubjectX500PrincipalExtractor();

	@Test
	void extractWhenCnPatternSetThenExtractsPrincipalName() throws Exception {
		Object principal = this.extractor.extractPrincipal(X509TestUtils.buildTestCertificate());

		assertThat(principal).isEqualTo("Luke Taylor");
	}

	@Test
	void extractWhenEmailPatternSetThenExtractsPrincipalName() throws Exception {
		this.extractor.setExtractPrincipalNameFromEmail(true);

		Object principal = this.extractor.extractPrincipal(X509TestUtils.buildTestCertificate());

		assertThat(principal).isEqualTo("luke@monkeymachine");
	}

	@Test
	void extractWhenCnAtEndThenExtractsPrincipalName() throws Exception {
		Object principal = this.extractor.extractPrincipal(X509TestUtils.buildTestCertificateWithCnAtEnd());

		assertThat(principal).isEqualTo("Duke");
	}

	@Test
	void extractWhenDnEmbeddedInCnThenExtractsPrincipalName() throws Exception {
		Object principal = this.extractor.extractPrincipal(X509TestUtils.buildTestCertficateWithEmbeddedDn());

		assertThat(principal).isEqualTo("luke");
	}

	// gh-19254
	@Test
	void extractWhenMultipleCnsThenExtractsMostSpecificCn() throws Exception {
		Object principal = this.extractor.extractPrincipal(X509TestUtils.buildTestCertificateWithMultipleCns());

		assertThat(principal).isEqualTo("alice");
	}

	@Test
	void extractWhenEmailDnEmbeddedInCnThenExtractsEmail() throws Exception {
		this.extractor.setExtractPrincipalNameFromEmail(true);

		Object principal = this.extractor.extractPrincipal(X509TestUtils.buildTestCertficateWithEmbeddedEmailDn());

		assertThat(principal).isEqualTo("luke@monkeymachine");
	}

	@Test
	void setMessageSourceWhenNullThenThrowsException() {
		assertThatIllegalArgumentException().isThrownBy(() -> this.extractor.setMessageSource(null));
	}

	@Test
	void extractWhenCertificateIsNullThenFails() {
		assertThatIllegalArgumentException().isThrownBy(() -> this.extractor.extractPrincipal(null));
	}

}
