/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package s101;

import java.io.File;

import org.gradle.api.DefaultTask;
import org.gradle.api.tasks.TaskAction;

public class S101Install extends DefaultTask {
	@TaskAction
	public void install() throws Exception {
		S101PluginExtension extension = getProject().getExtensions().getByType(S101PluginExtension.class);
		File installationDirectory = extension.getInstallationDirectory().get();
		File configurationDirectory = extension.getConfigurationDirectory().get();
		S101Configurer configurer = new S101Configurer(getProject());
		configurer.install(installationDirectory, configurationDirectory);
	}


}
