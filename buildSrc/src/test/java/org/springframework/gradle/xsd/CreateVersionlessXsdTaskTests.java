/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.gradle.xsd;

import org.junit.jupiter.api.Test;
import org.springframework.gradle.xsd.CreateVersionlessXsdTask.MajorMinorVersion;
import org.springframework.gradle.xsd.CreateVersionlessXsdTask.XsdFileMajorMinorVersion;

import java.io.File;

import static org.assertj.core.api.AssertionsForClassTypes.assertThat;

/**
 * @author Rob Winch
 */
class CreateVersionlessXsdTaskTests {

	@Test
	void xsdCreateWhenValid() {
		File file = new File("spring-security-2.0.xsd");
		XsdFileMajorMinorVersion xsdFile = XsdFileMajorMinorVersion.create(file);
		assertThat(xsdFile).isNotNull();
		assertThat(xsdFile.getFile()).isEqualTo(file);
		assertThat(xsdFile.getVersion().getMajor()).isEqualTo(2);
		assertThat(xsdFile.getVersion().getMinor()).isEqualTo(0);
	}

	@Test
	void xsdCreateWhenPatchReleaseThenNull() {
		File file = new File("spring-security-2.0.1.xsd");
		XsdFileMajorMinorVersion xsdFile = XsdFileMajorMinorVersion.create(file);
		assertThat(xsdFile).isNull();
	}

	@Test
	void xsdCreateWhenNotXsdFileThenNull() {
		File file = new File("spring-security-2.0.txt");
		XsdFileMajorMinorVersion xsdFile = XsdFileMajorMinorVersion.create(file);
		assertThat(xsdFile).isNull();
	}

	@Test
	void xsdCreateWhenNotStartWithSpringSecurityThenNull() {
		File file = new File("spring-securityNO-2.0.xsd");
		XsdFileMajorMinorVersion xsdFile = XsdFileMajorMinorVersion.create(file);
		assertThat(xsdFile).isNull();
	}

	@Test
	void isGreaterWhenMajorLarger() {
		MajorMinorVersion larger = new MajorMinorVersion(2,0);
		MajorMinorVersion smaller = new MajorMinorVersion(1,0);
		assertThat(larger.isGreaterThan(smaller)).isTrue();
		assertThat(smaller.isGreaterThan(larger)).isFalse();
	}

	@Test
	void isGreaterWhenMinorLarger() {
		MajorMinorVersion larger = new MajorMinorVersion(1,1);
		MajorMinorVersion smaller = new MajorMinorVersion(1,0);
		assertThat(larger.isGreaterThan(smaller)).isTrue();
		assertThat(smaller.isGreaterThan(larger)).isFalse();
	}

	@Test
	void isGreaterWhenMajorAndMinorLarger() {
		MajorMinorVersion larger = new MajorMinorVersion(2,1);
		MajorMinorVersion smaller = new MajorMinorVersion(1,0);
		assertThat(larger.isGreaterThan(smaller)).isTrue();
		assertThat(smaller.isGreaterThan(larger)).isFalse();
	}

	@Test
	void isGreaterWhenSame() {
		MajorMinorVersion first = new MajorMinorVersion(1,0);
		MajorMinorVersion second = new MajorMinorVersion(1,0);
		assertThat(first.isGreaterThan(second)).isFalse();
		assertThat(second.isGreaterThan(first)).isFalse();
	}
}
