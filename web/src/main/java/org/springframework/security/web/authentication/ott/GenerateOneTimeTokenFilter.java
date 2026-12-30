/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.authentication.ott;

import java.io.IOException;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.springframework.http.HttpMethod;
import org.springframework.security.authentication.ott.GenerateOneTimeTokenRequest;
import org.springframework.security.authentication.ott.OneTimeToken;
import org.springframework.security.authentication.ott.OneTimeTokenService;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.util.Assert;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Filter that process a One-Time Token generation request.
 *
 * @author Marcus da Coregio
 * @since 6.4
 * @see OneTimeTokenService
 */
public final class GenerateOneTimeTokenFilter extends OncePerRequestFilter {

	public static final String DEFAULT_GENERATE_URL = "/ott/generate";

	private final OneTimeTokenService tokenService;

	private final OneTimeTokenGenerationSuccessHandler tokenGenerationSuccessHandler;

	private RequestMatcher requestMatcher = PathPatternRequestMatcher.withDefaults()
		.matcher(HttpMethod.POST, DEFAULT_GENERATE_URL);

	private GenerateOneTimeTokenRequestResolver requestResolver = new DefaultGenerateOneTimeTokenRequestResolver();

	public GenerateOneTimeTokenFilter(OneTimeTokenService tokenService,
			OneTimeTokenGenerationSuccessHandler tokenGenerationSuccessHandler) {
		Assert.notNull(tokenService, "tokenService cannot be null");
		Assert.notNull(tokenGenerationSuccessHandler, "tokenGenerationSuccessHandler cannot be null");
		this.tokenService = tokenService;
		this.tokenGenerationSuccessHandler = tokenGenerationSuccessHandler;
	}

	@Override
	protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
			throws ServletException, IOException {
		if (!this.requestMatcher.matches(request)) {
			filterChain.doFilter(request, response);
			return;
		}
		GenerateOneTimeTokenRequest generateRequest = this.requestResolver.resolve(request);
		if (generateRequest == null) {
			filterChain.doFilter(request, response);
			return;
		}
		OneTimeToken ott = this.tokenService.generate(generateRequest);
		this.tokenGenerationSuccessHandler.handle(request, response, ott);
	}

	/**
	 * Use the given {@link RequestMatcher} to match the request.
	 * @param requestMatcher
	 */
	public void setRequestMatcher(RequestMatcher requestMatcher) {
		Assert.notNull(requestMatcher, "requestMatcher cannot be null");
		this.requestMatcher = requestMatcher;
	}

	/**
	 * Use the given {@link GenerateOneTimeTokenRequestResolver} to resolve
	 * {@link GenerateOneTimeTokenRequest}.
	 * @param requestResolver {@link GenerateOneTimeTokenRequestResolver}
	 * @since 6.5
	 */
	public void setRequestResolver(GenerateOneTimeTokenRequestResolver requestResolver) {
		Assert.notNull(requestResolver, "requestResolver cannot be null");
		this.requestResolver = requestResolver;
	}

}
