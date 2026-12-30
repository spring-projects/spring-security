/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.authorization.method;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

import org.junit.jupiter.api.Test;

import org.springframework.aop.Pointcut;
import org.springframework.aop.support.AopUtils;
import org.springframework.security.access.prepost.PreAuthorize;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests for {@link AuthorizationMethodPointcuts}
 */
public class AuthorizationMethodPointcutsTests {

	@Test
	public void forAnnotationsWhenAnnotationThenClassBasedAnnotationPointcut() {
		Pointcut preAuthorize = AuthorizationMethodPointcuts.forAnnotations(PreAuthorize.class);
		assertThat(AopUtils.canApply(preAuthorize, ClassController.class)).isTrue();
		assertThat(AopUtils.canApply(preAuthorize, NoController.class)).isFalse();
	}

	@Test
	public void forAnnotationsWhenAnnotationThenMethodBasedAnnotationPointcut() {
		Pointcut preAuthorize = AuthorizationMethodPointcuts.forAnnotations(PreAuthorize.class);
		assertThat(AopUtils.canApply(preAuthorize, MethodController.class)).isTrue();
	}

	@Test
	public void forAnnotationsWhenAnnotationThenClassInheritancePointcut() {
		Pointcut preAuthorize = AuthorizationMethodPointcuts.forAnnotations(PreAuthorize.class);
		assertThat(AopUtils.canApply(preAuthorize, InterfacedClassController.class)).isTrue();
	}

	@Test
	public void forAnnotationsWhenAnnotationThenMethodInheritancePointcut() {
		Pointcut preAuthorize = AuthorizationMethodPointcuts.forAnnotations(PreAuthorize.class);
		assertThat(AopUtils.canApply(preAuthorize, InterfacedMethodController.class)).isTrue();
	}

	@Test
	public void forAnnotationsWhenAnnotationThenAnnotationClassInheritancePointcut() {
		Pointcut preAuthorize = AuthorizationMethodPointcuts.forAnnotations(PreAuthorize.class);
		assertThat(AopUtils.canApply(preAuthorize, InterfacedAnnotationClassController.class)).isTrue();
	}

	@Test
	public void forAnnotationsWhenAnnotationThenAnnotationMethodInheritancePointcut() {
		Pointcut preAuthorize = AuthorizationMethodPointcuts.forAnnotations(PreAuthorize.class);
		assertThat(AopUtils.canApply(preAuthorize, InterfacedAnnotationMethodController.class)).isTrue();
	}

	@PreAuthorize("hasAuthority('APP')")
	public static class ClassController {

		String methodOne(String paramOne) {
			return "value";
		}

	}

	public static class MethodController {

		@PreAuthorize("hasAuthority('APP')")
		String methodOne(String paramOne) {
			return "value";
		}

	}

	public static class NoController {

		String methodOne(String paramOne) {
			return "value";
		}

	}

	@PreAuthorize("hasAuthority('APP')")
	public interface ClassControllerInterface {

		String methodOne(String paramOne);

	}

	public static class InterfacedClassController implements ClassControllerInterface {

		public String methodOne(String paramOne) {
			return "value";
		}

	}

	public interface MethodControllerInterface {

		@PreAuthorize("hasAuthority('APP')")
		String methodOne(String paramOne);

	}

	public static class InterfacedMethodController implements MethodControllerInterface {

		public String methodOne(String paramOne) {
			return "value";
		}

	}

	@Target({ ElementType.METHOD, ElementType.TYPE })
	@Retention(RetentionPolicy.RUNTIME)
	@PreAuthorize("hasAuthority('APP')")
	@interface MyAnnotation {

	}

	@MyAnnotation
	public interface ClassAnnotationControllerInterface {

		String methodOne(String paramOne);

	}

	public static class InterfacedAnnotationClassController implements ClassAnnotationControllerInterface {

		public String methodOne(String paramOne) {
			return "value";
		}

	}

	public interface MethodAnnotationControllerInterface {

		@MyAnnotation
		String methodOne(String paramOne);

	}

	public static class InterfacedAnnotationMethodController implements MethodAnnotationControllerInterface {

		public String methodOne(String paramOne) {
			return "value";
		}

	}

}
