/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.docs.reactive.authentication.disablingdefaultsubmitpage;

import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;

// tag::snippet[]
@Controller
public class MyController {

	@GetMapping("/my-ott-submit")
	public String ottSubmitPage() {
		return "my-ott-submit";
	}

}
// end::snippet[]