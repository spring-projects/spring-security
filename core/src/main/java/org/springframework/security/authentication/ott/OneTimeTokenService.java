/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.authentication.ott;

import org.jspecify.annotations.Nullable;

/**
 * Interface for generating and consuming one-time tokens.
 *
 * @author Marcus da Coregio
 * @since 6.4
 */
public interface OneTimeTokenService {

	/**
	 * Generates a one-time token based on the provided generate request.
	 * @param request the generate request containing the necessary information to
	 * generate the token
	 * @return the generated {@link OneTimeToken}, never {@code null}.
	 */
	OneTimeToken generate(GenerateOneTimeTokenRequest request);

	/**
	 * Consumes a one-time token based on the provided authentication token.
	 * @param authenticationToken the authentication token containing the one-time token
	 * value to be consumed
	 * @return the consumed {@link OneTimeToken} or {@code null} if the token is invalid
	 */
	@Nullable OneTimeToken consume(OneTimeTokenAuthenticationToken authenticationToken);

}
