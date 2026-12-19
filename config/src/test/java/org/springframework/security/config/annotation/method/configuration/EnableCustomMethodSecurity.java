/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.config.annotation.method.configuration;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

import org.springframework.context.annotation.AdviceMode;
import org.springframework.core.annotation.AliasFor;

/**
 * @author Evgeniy Cheban
 */
@Retention(RetentionPolicy.RUNTIME)
@Target(ElementType.TYPE)
@EnableMethodSecurity
public @interface EnableCustomMethodSecurity {

	@AliasFor(annotation = EnableMethodSecurity.class, attribute = "proxyTargetClass")
	boolean proxyTargetClass() default false;

	@AliasFor(annotation = EnableMethodSecurity.class, attribute = "mode")
	AdviceMode mode() default AdviceMode.PROXY;

}
