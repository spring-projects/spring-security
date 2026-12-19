/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.kerberos.authentication.sun;

import java.security.Principal;
import java.util.HashSet;

import javax.security.auth.Subject;

/**
 * JAAS utility functions.
 *
 * @author Bogdan Mustiata
 */
public final class JaasUtil {

	/**
	 * Copy the principal and the credentials into a new Subject.
	 * @param subject
	 * @return
	 */
	public static Subject copySubject(Subject subject) {
		Subject subjectCopy = new Subject(false, new HashSet<Principal>(subject.getPrincipals()),
				new HashSet<Object>(subject.getPublicCredentials()),
				new HashSet<Object>(subject.getPrivateCredentials()));

		return subjectCopy;
	}

	private JaasUtil() {
	}

}
