/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.kerberos.client.docs;

import org.springframework.security.kerberos.client.KerberosRestTemplate;

public class KerberosRestTemplateConfig {

//tag::snippetA[]
    public void doWithTicketCache() {
        KerberosRestTemplate restTemplate =
                new KerberosRestTemplate();
        restTemplate.getForObject("http://neo.example.org:8080/hello", String.class);
    }
//end::snippetA[]

//tag::snippetB[]
    public void doWithKeytabFile() {
        KerberosRestTemplate restTemplate =
                new KerberosRestTemplate("/tmp/user2.keytab", "user2@EXAMPLE.ORG");
        restTemplate.getForObject("http://neo.example.org:8080/hello", String.class);
    }
//end::snippetB[]

}
