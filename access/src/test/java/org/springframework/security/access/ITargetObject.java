/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.access;

/**
 * Represents the interface of a secured object.
 *
 * @author Ben Alex
 */
public interface ITargetObject {

	Integer computeHashCode(String input);

	int countLength(String input);

	String makeLowerCase(String input);

	String makeUpperCase(String input);

	String publicMakeLowerCase(String input);

}
