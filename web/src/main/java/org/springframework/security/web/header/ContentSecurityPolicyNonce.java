/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.header;

/**
 * A container of a Content Security Policy nonce for universal access.
 *
 * @author Ziqin Wang
 * @since 7.2
 * @see ContentSecurityPolicyNonceGeneratingFilter
 * @see org.springframework.security.web.server.header.ContentSecurityPolicyNonceGeneratingWebFilter
 */
public interface ContentSecurityPolicyNonce {

	String getNonce();

}
