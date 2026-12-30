/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.test.aot.hint;

import java.util.Arrays;
import java.util.stream.Stream;

import org.springframework.aot.hint.MemberCategory;
import org.springframework.aot.hint.RuntimeHints;
import org.springframework.core.annotation.MergedAnnotation;
import org.springframework.core.annotation.MergedAnnotations;
import org.springframework.security.test.context.support.WithSecurityContext;
import org.springframework.test.context.aot.TestRuntimeHintsRegistrar;

import static org.springframework.core.annotation.MergedAnnotations.SearchStrategy.SUPERCLASS;

/**
 * {@link TestRuntimeHintsRegistrar} implementation that register runtime hints for
 * {@link WithSecurityContext#factory()} classes.
 *
 * @author Marcus da Coregio
 * @since 6.0
 */
class WithSecurityContextTestRuntimeHints implements TestRuntimeHintsRegistrar {

	@Override
	public void registerHints(RuntimeHints hints, Class<?> testClass, ClassLoader classLoader) {
		Stream.concat(getClassAnnotations(testClass), getMethodAnnotations(testClass))
			.filter(MergedAnnotation::isPresent)
			.map((withSecurityContext) -> withSecurityContext.getClass("factory"))
			.forEach((factory) -> registerDeclaredConstructors(hints, factory));
	}

	private Stream<MergedAnnotation<WithSecurityContext>> getClassAnnotations(Class<?> testClass) {
		return MergedAnnotations.search(SUPERCLASS).from(testClass).stream(WithSecurityContext.class);
	}

	private Stream<MergedAnnotation<WithSecurityContext>> getMethodAnnotations(Class<?> testClass) {
		return Arrays.stream(testClass.getDeclaredMethods())
			.map((method) -> MergedAnnotations.from(method, SUPERCLASS).get(WithSecurityContext.class));
	}

	private void registerDeclaredConstructors(RuntimeHints hints, Class<?> factory) {
		hints.reflection().registerType(factory, MemberCategory.INVOKE_DECLARED_CONSTRUCTORS);
	}

}
