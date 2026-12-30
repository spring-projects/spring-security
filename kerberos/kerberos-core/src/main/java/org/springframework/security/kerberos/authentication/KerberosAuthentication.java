/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.kerberos.authentication;

public interface KerberosAuthentication {

	JaasSubjectHolder getJaasSubjectHolder();

}
