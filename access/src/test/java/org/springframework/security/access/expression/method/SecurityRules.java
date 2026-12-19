/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.access.expression.method;

public final class SecurityRules {

	private SecurityRules() {
	}

	public static boolean disallow() {
		return false;
	}

	public static boolean allow() {
		return false;
	}

	public static boolean isJoe(String s) {
		return "joe".equals(s);
	}

}
