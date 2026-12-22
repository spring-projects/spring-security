/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.core.annotation;

import java.lang.annotation.Annotation;
import java.lang.reflect.AnnotatedElement;
import java.lang.reflect.Method;
import java.lang.reflect.Parameter;

import org.jspecify.annotations.Nullable;

import org.springframework.core.annotation.MergedAnnotation;
import org.springframework.util.Assert;

/**
 * An abstract class to hide the {@link MergedAnnotation} implementation details.
 *
 * <p>
 * Also handy for allowing each scanner to delegate to another without needing to
 * synthesize twice.
 */
abstract class AbstractSecurityAnnotationScanner<A extends Annotation> implements SecurityAnnotationScanner<A> {

	/**
	 * {@inheritDoc}
	 **/
	@Override
	public @Nullable A scan(Method method, Class<?> targetClass) {
		Assert.notNull(targetClass, "targetClass cannot be null");
		MergedAnnotation<A> annotation = merge(method, targetClass);
		if (annotation == null) {
			return null;
		}
		return annotation.synthesize();
	}

	/**
	 * {@inheritDoc}
	 **/
	@Override
	public @Nullable A scan(Parameter parameter) {
		MergedAnnotation<A> annotation = merge(parameter, null);
		if (annotation == null) {
			return null;
		}
		return annotation.synthesize();
	}

	abstract @Nullable MergedAnnotation<A> merge(AnnotatedElement element, @Nullable Class<?> targetClass);

}
