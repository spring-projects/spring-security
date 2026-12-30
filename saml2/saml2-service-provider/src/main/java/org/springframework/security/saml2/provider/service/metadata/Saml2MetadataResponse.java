/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.saml2.provider.service.metadata;

public class Saml2MetadataResponse {

	private final String metadata;

	private final String fileName;

	public Saml2MetadataResponse(String metadata, String fileName) {
		this.metadata = metadata;
		this.fileName = fileName;
	}

	public String getMetadata() {
		return this.metadata;
	}

	public String getFileName() {
		return this.fileName;
	}

}
