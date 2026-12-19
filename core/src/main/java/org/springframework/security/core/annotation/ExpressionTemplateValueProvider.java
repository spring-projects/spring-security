/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.core.annotation;

/**
 * Provides a mechanism for providing custom values from enum types used in security
 * meta-annotation expressions. For example:
 *
 * <pre>
 * enum Permission implements ExpressionTemplateValueProvider {
 *   READ,
 *   WRITE;
 *
 *   &#64;Override
 *   public String getExpressionTemplateValue() {
 *     return switch (this) {
 *       case READ -> "user.permission-read";
 *       case WRITE -> "user.permission-write";
 *     };
 *   }
 *
 * }
 * </pre>
 *
 * @author Mike Heath
 * @since 7.0
 */
public interface ExpressionTemplateValueProvider {

	/**
	 * Returns the value to be used in an expression template.
	 * @return the value to be used in an expression template
	 */
	String getExpressionTemplateValue();

}
