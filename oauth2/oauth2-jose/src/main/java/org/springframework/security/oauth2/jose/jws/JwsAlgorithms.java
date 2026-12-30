/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.jose.jws;

/**
 * The cryptographic algorithms defined by the JSON Web Algorithms (JWA) specification and
 * used by JSON Web Signature (JWS) to digitally sign or create a MAC of the contents of
 * the JWS Protected Header and JWS Payload.
 *
 * @author Joe Grandja
 * @since 5.0
 * @see <a target="_blank" href="https://tools.ietf.org/html/rfc7518">JSON Web Algorithms
 * (JWA)</a>
 * @see <a target="_blank" href="https://tools.ietf.org/html/rfc7515">JSON Web Signature
 * (JWS)</a>
 * @see <a target="_blank" href=
 * "https://tools.ietf.org/html/rfc7518#section-3">Cryptographic Algorithms for Digital
 * Signatures and MACs</a>
 */
public final class JwsAlgorithms {

	/**
	 * HMAC using SHA-256 (Required).
	 */
	public static final String HS256 = "HS256";

	/**
	 * HMAC using SHA-384 (Optional).
	 */
	public static final String HS384 = "HS384";

	/**
	 * HMAC using SHA-512 (Optional).
	 */
	public static final String HS512 = "HS512";

	/**
	 * RSASSA-PKCS1-v1_5 using SHA-256 (Recommended).
	 */
	public static final String RS256 = "RS256";

	/**
	 * RSASSA-PKCS1-v1_5 using SHA-384 (Optional).
	 */
	public static final String RS384 = "RS384";

	/**
	 * RSASSA-PKCS1-v1_5 using SHA-512 (Optional).
	 */
	public static final String RS512 = "RS512";

	/**
	 * ECDSA using P-256 and SHA-256 (Recommended+).
	 */
	public static final String ES256 = "ES256";

	/**
	 * ECDSA using P-384 and SHA-384 (Optional).
	 */
	public static final String ES384 = "ES384";

	/**
	 * ECDSA using P-521 and SHA-512 (Optional).
	 */
	public static final String ES512 = "ES512";

	/**
	 * RSASSA-PSS using SHA-256 and MGF1 with SHA-256 (Optional).
	 */
	public static final String PS256 = "PS256";

	/**
	 * RSASSA-PSS using SHA-384 and MGF1 with SHA-384 (Optional).
	 */
	public static final String PS384 = "PS384";

	/**
	 * RSASSA-PSS using SHA-512 and MGF1 with SHA-512 (Optional).
	 */
	public static final String PS512 = "PS512";

	private JwsAlgorithms() {
	}

}
