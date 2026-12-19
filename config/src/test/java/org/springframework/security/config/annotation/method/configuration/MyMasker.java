/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.config.annotation.method.configuration;

public class MyMasker {

	public String getMask(String value) {
		return value + "-masked";
	}

	public String getMask() {
		return "mask";
	}

}
