/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.authentication.jaas;

import java.util.List;

import javax.security.auth.login.LoginContext;

import org.jspecify.annotations.Nullable;

import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.GrantedAuthority;

/**
 * UsernamePasswordAuthenticationToken extension to carry the Jaas LoginContext that the
 * user was logged into.
 *
 * @author Ray Krueger
 */
public class JaasAuthenticationToken extends UsernamePasswordAuthenticationToken {

	private static final long serialVersionUID = 620L;

	private final transient LoginContext loginContext;

	public JaasAuthenticationToken(Object principal, @Nullable Object credentials, LoginContext loginContext) {
		super(principal, credentials);
		this.loginContext = loginContext;
	}

	public JaasAuthenticationToken(Object principal, @Nullable Object credentials, List<GrantedAuthority> authorities,
			LoginContext loginContext) {
		super(principal, credentials, authorities);
		this.loginContext = loginContext;
	}

	protected JaasAuthenticationToken(Builder<?> builder) {
		super(builder);
		this.loginContext = builder.loginContext;
	}

	public LoginContext getLoginContext() {
		return this.loginContext;
	}

	@Override
	public Builder<?> toBuilder() {
		return new Builder<>(this);
	}

	/**
	 * A builder of {@link JaasAuthenticationToken} instances.
	 *
	 * @since 7.0
	 */
	public static class Builder<B extends Builder<B>> extends UsernamePasswordAuthenticationToken.Builder<B> {

		private LoginContext loginContext;

		protected Builder(JaasAuthenticationToken token) {
			super(token);
			this.loginContext = token.getLoginContext();
		}

		/**
		 * Use this {@link LoginContext}.
		 * @param loginContext the {@link LoginContext} to use
		 * @return the {@link Builder} for further configurations
		 */
		public B loginContext(LoginContext loginContext) {
			this.loginContext = loginContext;
			return (B) this;
		}

		@Override
		public JaasAuthenticationToken build() {
			return new JaasAuthenticationToken(this);
		}

	}

}
