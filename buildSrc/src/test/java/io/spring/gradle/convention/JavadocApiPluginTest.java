/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package io.spring.gradle.convention;

import java.io.File;

import org.apache.commons.io.FileUtils;
import static org.assertj.core.api.Assertions.assertThat;
import org.gradle.api.Project;
import org.gradle.api.tasks.javadoc.Javadoc;
import org.gradle.testfixtures.ProjectBuilder;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

/**
 * @author Rob Winch
 */
public class JavadocApiPluginTest {
	Project rootProject;

	@AfterEach
	public void cleanup() throws Exception {
		if (rootProject != null) {
			FileUtils.deleteDirectory(rootProject.getProjectDir());
		}
	}

	@Test
	public void applyWhenNotOverrideThenPropertiesDefaulted() {
		rootProject = ProjectBuilder.builder().build();
		rootProject.getPlugins().apply(JavadocApiPlugin.class);

		Javadoc apiTask = (Javadoc) rootProject.getTasks().getByPath("api");

		assertThat(apiTask).isNotNull();
		assertThat(apiTask.getGroup()).isEqualTo("Documentation");
		assertThat(apiTask.getDescription()).isEqualTo("Generates aggregated Javadoc API documentation.");
		assertThat(apiTask.getMaxMemory()).isEqualTo("1024m");
		assertThat(apiTask.getDestinationDir()).isEqualTo(new File(rootProject.getBuildDir(), "api"));
	}

}
