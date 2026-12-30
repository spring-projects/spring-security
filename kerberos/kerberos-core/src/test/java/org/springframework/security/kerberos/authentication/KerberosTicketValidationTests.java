/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.kerberos.authentication;

import javax.security.auth.Subject;

import org.ietf.jgss.GSSContext;
import org.ietf.jgss.GSSCredential;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

public class KerberosTicketValidationTests {

	private String username = "username";

	private Subject subject = new Subject();

	private byte[] responseToken = "token".getBytes();

	private GSSContext gssContext = mock(GSSContext.class);

	private GSSCredential delegationCredential = mock(GSSCredential.class);

	@Test
	public void createResultOfTicketValidationWithSubject() {

		KerberosTicketValidation ticketValidation = new KerberosTicketValidation(this.username, this.subject,
				this.responseToken, this.gssContext);

		assertThat(ticketValidation.username()).isEqualTo(this.username);
		assertThat(ticketValidation.responseToken()).isEqualTo(this.responseToken);
		assertThat(ticketValidation.getGssContext()).isEqualTo(this.gssContext);

		assertThat(ticketValidation.getDelegationCredential()).withFailMessage("With no credential delegation")
			.isNull();
	}

	@Test
	public void createResultOfTicketValidationWithSubjectAndDelegation() {

		KerberosTicketValidation ticketValidation = new KerberosTicketValidation(this.username, this.subject,
				this.responseToken, this.gssContext, this.delegationCredential);

		assertThat(ticketValidation.username()).isEqualTo(this.username);
		assertThat(ticketValidation.responseToken()).isEqualTo(this.responseToken);
		assertThat(ticketValidation.getGssContext()).isEqualTo(this.gssContext);

		assertThat(ticketValidation.getDelegationCredential()).withFailMessage("With credential delegation")
			.isEqualTo(this.delegationCredential);
	}

}
