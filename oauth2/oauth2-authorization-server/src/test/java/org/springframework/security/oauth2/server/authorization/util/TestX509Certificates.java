/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.server.authorization.util;

import java.security.KeyPair;
import java.security.cert.X509Certificate;

/**
 * @author Joe Grandja
 */
public final class TestX509Certificates {

	public static final X509Certificate[] DEMO_CLIENT_PKI_CERTIFICATE;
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

			// Generate certificate for demo-client-sample
			KeyPair demoClientKeyPair = X509CertificateUtils.generateRSAKeyPair();
			distinguishedName = "CN=demo-client-sample, OU=Spring Samples, O=Spring, C=US";
			X509Certificate demoClientCertificate = X509CertificateUtils.createEndEntityCertificate(caCertificate,
					caKeyPair.getPrivate(), demoClientKeyPair.getPublic(), distinguishedName);

			DEMO_CLIENT_PKI_CERTIFICATE = new X509Certificate[] { demoClientCertificate, caCertificate,
					rootCertificate };
		}
		catch (Exception ex) {
			throw new IllegalStateException(ex);
		}
	}

	public static final X509Certificate[] DEMO_CLIENT_SELF_SIGNED_CERTIFICATE;
	static {
		try {
			// Generate self-signed certificate for demo-client-sample
			KeyPair keyPair = X509CertificateUtils.generateRSAKeyPair();
			String distinguishedName = "CN=demo-client-sample, OU=Spring Samples, O=Spring, C=US";
			X509Certificate demoClientSelfSignedCertificate = X509CertificateUtils.createTrustAnchorCertificate(keyPair,
					distinguishedName);

			DEMO_CLIENT_SELF_SIGNED_CERTIFICATE = new X509Certificate[] { demoClientSelfSignedCertificate };
		}
		catch (Exception ex) {
			throw new IllegalStateException(ex);
		}
	}

	private TestX509Certificates() {
	}

}
