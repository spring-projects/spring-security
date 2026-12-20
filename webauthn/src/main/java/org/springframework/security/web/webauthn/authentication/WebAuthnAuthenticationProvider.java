/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.webauthn.authentication;

import java.util.Collection;
import java.util.HashSet;

import org.springframework.security.authentication.AccountStatusUserDetailsChecker;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.FactorGrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsChecker;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialUserEntity;
import org.springframework.security.web.webauthn.management.RelyingPartyAuthenticationRequest;
import org.springframework.security.web.webauthn.management.WebAuthnRelyingPartyOperations;
import org.springframework.util.Assert;

/**
 * An {@link AuthenticationProvider} that uses {@link WebAuthnRelyingPartyOperations} for
 * authentication using an {@link WebAuthnAuthenticationRequestToken}. First
 * {@link WebAuthnRelyingPartyOperations#authenticate(RelyingPartyAuthenticationRequest)}
 * is invoked. The result is a username passed into {@link UserDetailsService}. The
 * {@link UserDetails} is used to create an {@link Authentication}.
 *
 * @author Rob Winch
 * @since 6.4
 */
public class WebAuthnAuthenticationProvider implements AuthenticationProvider {

	private static final String AUTHORITY = FactorGrantedAuthority.WEBAUTHN_AUTHORITY;

	private final WebAuthnRelyingPartyOperations relyingPartyOperations;

	private final UserDetailsService userDetailsService;
	private final UserDetailsChecker userDetailsChecker = new AccountStatusUserDetailsChecker();


	/**
	 * Creates a new instance.
	 * @param relyingPartyOperations the {@link WebAuthnRelyingPartyOperations} to use.
	 * Cannot be null.
	 * @param userDetailsService the {@link UserDetailsService} to use. Cannot be null.
	 */
	public WebAuthnAuthenticationProvider(WebAuthnRelyingPartyOperations relyingPartyOperations,
			UserDetailsService userDetailsService) {
		Assert.notNull(relyingPartyOperations, "relyingPartyOperations cannot be null");
		Assert.notNull(userDetailsService, "userDetailsService cannot be null");
		this.relyingPartyOperations = relyingPartyOperations;
		this.userDetailsService = userDetailsService;
	}

	@Override
	public Authentication authenticate(Authentication authentication) throws AuthenticationException {
		WebAuthnAuthenticationRequestToken webAuthnRequest = (WebAuthnAuthenticationRequestToken) authentication;
		try {
			PublicKeyCredentialUserEntity userEntity = this.relyingPartyOperations
				.authenticate(webAuthnRequest.getWebAuthnRequest());
			String username = userEntity.getName();
			UserDetails userDetails = this.userDetailsService.loadUserByUsername(username);
			this.userDetailsChecker.check(userDetails);
			Collection<GrantedAuthority> authorities = new HashSet<>(userDetails.getAuthorities());
			authorities.add(FactorGrantedAuthority.fromAuthority(AUTHORITY));
			return new WebAuthnAuthentication(userEntity, authorities);
		}
		catch (RuntimeException ex) {
			throw new BadCredentialsException(ex.getMessage(), ex);
		}
	}

	@Override
	public boolean supports(Class<?> authentication) {
		return WebAuthnAuthenticationRequestToken.class.isAssignableFrom(authentication);
	}

}
