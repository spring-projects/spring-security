/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.jose;

import java.security.KeyPair;
import java.security.cert.X509Certificate;

/**
 * @author Joe Grandja
 * @since 6.3
 */
public final class TestX509Certificates {

	public static final X509Certificate[] DEFAULT_PKI_CERTIFICATE;
	static {
		try {
			// Generate the Root certificate (Trust Anchor or most-trusted CA)
			KeyPair rootKeyPair = X509CertificateUtils.generateRSAKeyPair();
			String distinguishedName = "CN=spring-samples-trusted-ca, OU=Spring Samples, O=Spring, C=US";
			X509Certificate rootCertificate = X509CertificateUtils.createTrustAnchorCertificate(rootKeyPair,
					distinguishedName);

			// Generate the CA (intermediary) certificate
			KeyPair caKeyPair = X509CertificateUtils.generateRSAKeyPair();
			distinguishedName = "CN=spring-samples-ca, OU=Spring Samples, O=Spring, C=US";
			X509Certificate caCertificate = X509CertificateUtils.createCACertificate(rootCertificate,
					rootKeyPair.getPrivate(), caKeyPair.getPublic(), distinguishedName);

			// Generate certificate for subject1
			KeyPair subject1KeyPair = X509CertificateUtils.generateRSAKeyPair();
			distinguishedName = "CN=subject1, OU=Spring Samples, O=Spring, C=US";
			X509Certificate subject1Certificate = X509CertificateUtils.createEndEntityCertificate(caCertificate,
					caKeyPair.getPrivate(), subject1KeyPair.getPublic(), distinguishedName);

			DEFAULT_PKI_CERTIFICATE = new X509Certificate[] { subject1Certificate, caCertificate, rootCertificate };
		}
		catch (Exception ex) {
			throw new IllegalStateException(ex);
		}
	}

	public static final X509Certificate[] DEFAULT_SELF_SIGNED_CERTIFICATE;
	static {
		try {
			// Generate self-signed certificate for subject1
			KeyPair keyPair = X509CertificateUtils.generateRSAKeyPair();
			String distinguishedName = "CN=subject1, OU=Spring Samples, O=Spring, C=US";
			X509Certificate subject1SelfSignedCertificate = X509CertificateUtils.createTrustAnchorCertificate(keyPair,
					distinguishedName);

			DEFAULT_SELF_SIGNED_CERTIFICATE = new X509Certificate[] { subject1SelfSignedCertificate };
		}
		catch (Exception ex) {
			throw new IllegalStateException(ex);
		}
	}

	private TestX509Certificates() {
	}

}
