/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.config.method;

/**
 * @author Rob Winch
 *
 */
public class Contact {

	private String name;

	/**
	 * @param name
	 */
	public Contact(String name) {
		this.name = name;
	}

	/**
	 * @return the name
	 */
	public String getName() {
		return this.name;
	}

}
