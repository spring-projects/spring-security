/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.test.web.servlet.response;

import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.test.context.TestSecurityContextHolder;
import org.springframework.security.test.web.support.WebTestUtils;
import org.springframework.security.web.context.SecurityContextRepository;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.ResultHandler;

/**
 * Security related {@link MockMvc} {@link ResultHandler}s.
 *
 * @author Marcus da Coregio
 * @since 5.6
 */
public final class SecurityMockMvcResultHandlers {

	private SecurityMockMvcResultHandlers() {
	}

	/**
	 * Exports the {@link SecurityContext} from {@link TestSecurityContextHolder} to
	 * {@link SecurityContextHolder}. If {@link TestSecurityContextHolder} does not
	 * contain an {@link org.springframework.security.core.Authentication}, the
	 * {@link SecurityContext} saved by the request in the
	 * {@link SecurityContextRepository} is exported instead.
	 */
	public static ResultHandler exportTestSecurityContext() {
		return new ExportTestSecurityContextHandler();
	}

	/**
	 * A {@link ResultHandler} that copies the {@link SecurityContext} from
	 * {@link TestSecurityContextHolder}, or from the {@link SecurityContextRepository}
	 * when {@link TestSecurityContextHolder} has no authentication, to
	 * {@link SecurityContextHolder}.
	 *
	 * @author Marcus da Coregio
	 * @since 5.6
	 */
	private static class ExportTestSecurityContextHandler implements ResultHandler {

		@Override
		public void handle(MvcResult result) {
			SecurityContext securityContext = TestSecurityContextHolder.getContext();
			if (securityContext.getAuthentication() == null) {
				SecurityContextRepository securityContextRepository = WebTestUtils
					.getSecurityContextRepository(result.getRequest());
				SecurityContext repositoryContext = securityContextRepository.loadDeferredContext(result.getRequest())
					.get();
				if (repositoryContext.getAuthentication() != null) {
					securityContext = repositoryContext;
				}
			}
			SecurityContextHolder.setContext(securityContext);
		}

	}

}
