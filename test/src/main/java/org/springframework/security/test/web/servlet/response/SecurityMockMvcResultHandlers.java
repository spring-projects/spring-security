/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.test.web.servlet.response;

import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.test.context.TestSecurityContextHolder;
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
	 * {@link SecurityContextHolder}.
	 */
	public static ResultHandler exportTestSecurityContext() {
		return new ExportTestSecurityContextHandler();
	}

	/**
	 * A {@link ResultHandler} that copies the {@link SecurityContext} from
	 * {@link TestSecurityContextHolder} to {@link SecurityContextHolder}.
	 *
	 * @author Marcus da Coregio
	 * @since 5.6
	 */
	private static class ExportTestSecurityContextHandler implements ResultHandler {

		@Override
		public void handle(MvcResult result) {
			SecurityContextHolder.setContext(TestSecurityContextHolder.getContext());
		}

	}

}
