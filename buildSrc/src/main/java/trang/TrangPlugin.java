/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package trang;

import org.gradle.api.Plugin;
import org.gradle.api.Project;

/**
 * Used for converting .rnc files to .xsd files.
 * @author Rob Winch
 */
public class TrangPlugin implements Plugin<Project> {
	@Override
	public void apply(Project project) {
		project.getTasks().register("rncToXsd", RncToXsd.class, (rncToXsd) -> {
			rncToXsd.setDescription("Converts .rnc to .xsd");
			rncToXsd.setGroup("Build");
		});
	}
}
