/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

/**
 * Implementation of password policy functionality based on the <a href=
 * "https://tools.ietf.org/draft/draft-behera-ldap-password-policy/draft-behera-ldap-password-policy-09.txt">
 * Password Policy for LDAP Directories</a>.
 * <p>
 * This code will not work with servers such as Active Directory, which do not implement
 * this standard.
 */
@NullMarked
package org.springframework.security.ldap.ppolicy;

import org.jspecify.annotations.NullMarked;
