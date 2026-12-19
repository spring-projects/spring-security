/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.authentication.ott.reactive;

import java.util.function.Function;

import reactor.core.publisher.Mono;

import org.springframework.security.authentication.ReactiveAuthenticationManager;
import org.springframework.security.authentication.ott.InvalidOneTimeTokenException;
import org.springframework.security.authentication.ott.OneTimeTokenAuthentication;
import org.springframework.security.authentication.ott.OneTimeTokenAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.userdetails.ReactiveUserDetailsService;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.util.Assert;

/**
 * A {@link ReactiveAuthenticationManager} for one time tokens.
 *
 * @author Max Batischev
 * @since 6.4
 */
public final class OneTimeTokenReactiveAuthenticationManager implements ReactiveAuthenticationManager {

	private final ReactiveOneTimeTokenService oneTimeTokenService;

	private final ReactiveUserDetailsService userDetailsService;

	public OneTimeTokenReactiveAuthenticationManager(ReactiveOneTimeTokenService oneTimeTokenService,
			ReactiveUserDetailsService userDetailsService) {
		Assert.notNull(oneTimeTokenService, "oneTimeTokenService cannot be null");
		Assert.notNull(userDetailsService, "userDetailsService cannot be null");
		this.oneTimeTokenService = oneTimeTokenService;
		this.userDetailsService = userDetailsService;
	}

	@Override
	public Mono<Authentication> authenticate(Authentication authentication) {
		if (!(authentication instanceof OneTimeTokenAuthenticationToken otpAuthenticationToken)) {
			return Mono.empty();
		}
		return this.oneTimeTokenService.consume(otpAuthenticationToken)
			.switchIfEmpty(Mono.defer(() -> Mono.error(new InvalidOneTimeTokenException("Invalid token"))))
			.flatMap((consumed) -> this.userDetailsService.findByUsername(consumed.getUsername()))
			.map(onSuccess(otpAuthenticationToken));
	}

	private Function<UserDetails, OneTimeTokenAuthentication> onSuccess(OneTimeTokenAuthenticationToken token) {
		return (user) -> {
			OneTimeTokenAuthentication authenticated = new OneTimeTokenAuthentication(user, user.getAuthorities());
			authenticated.setDetails(token.getDetails());
			return authenticated;
		};
	}

}
