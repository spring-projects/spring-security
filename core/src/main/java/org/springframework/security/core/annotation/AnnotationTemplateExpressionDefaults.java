/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.core.annotation;

/**
 * A component for configuring the expression attribute template of the parsed Spring
 * Security annotation.
 *
 * @author DingHao
 * @since 6.4
 * @see AuthenticationPrincipal
 * @see CurrentSecurityContext
 */
public class AnnotationTemplateExpressionDefaults {

	private boolean ignoreUnknown = true;

	/**
	 * Whether template resolution should ignore placeholders it doesn't recognize.
	 * <p>
	 * By default, this value is <code>true</code>.
	 */
	public boolean isIgnoreUnknown() {
		return this.ignoreUnknown;
	}

	/**
	 * Configure template resolution to ignore unknown placeholders. When set to
	 * <code>false</code>, template resolution will throw an exception for unknown
	 * placeholders.
	 * <p>
	 * By default, this value is <code>true</code>.
	 * @param ignoreUnknown - whether to ignore unknown placeholders parameters
	 */
	public void setIgnoreUnknown(boolean ignoreUnknown) {
		this.ignoreUnknown = ignoreUnknown;
	}

}
