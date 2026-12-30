/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.core.oidc;

import java.util.HashMap;
import java.util.Map;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests for {@link DefaultAddressStandardClaim}.
 *
 * @author Joe Grandja
 */
public class DefaultAddressStandardClaimTests {

	static final String FORMATTED_FIELD_NAME = "formatted";
	static final String STREET_ADDRESS_FIELD_NAME = "street_address";
	static final String LOCALITY_FIELD_NAME = "locality";
	static final String REGION_FIELD_NAME = "region";
	static final String POSTAL_CODE_FIELD_NAME = "postal_code";
	static final String COUNTRY_FIELD_NAME = "country";
	static final String FORMATTED = "formatted";
	static final String STREET_ADDRESS = "street_address";
	static final String LOCALITY = "locality";
	static final String REGION = "region";
	static final String POSTAL_CODE = "postal_code";
	static final String COUNTRY = "country";

	@Test
	public void buildWhenAllAttributesProvidedThenAllAttributesAreSet() {
		// @formatter:off
		AddressStandardClaim addressStandardClaim = new DefaultAddressStandardClaim.Builder()
				.formatted(FORMATTED)
				.streetAddress(STREET_ADDRESS)
				.locality(LOCALITY)
				.region(REGION)
				.postalCode(POSTAL_CODE)
				.country(COUNTRY)
				.build();
		// @formatter:on
		assertThat(addressStandardClaim.getFormatted()).isEqualTo(FORMATTED);
		assertThat(addressStandardClaim.getStreetAddress()).isEqualTo(STREET_ADDRESS);
		assertThat(addressStandardClaim.getLocality()).isEqualTo(LOCALITY);
		assertThat(addressStandardClaim.getRegion()).isEqualTo(REGION);
		assertThat(addressStandardClaim.getPostalCode()).isEqualTo(POSTAL_CODE);
		assertThat(addressStandardClaim.getCountry()).isEqualTo(COUNTRY);
	}

	@Test
	public void buildWhenAllAttributesProvidedToConstructorThenAllAttributesAreSet() {
		Map<String, Object> addressFields = new HashMap<>();
		addressFields.put(FORMATTED_FIELD_NAME, FORMATTED);
		addressFields.put(STREET_ADDRESS_FIELD_NAME, STREET_ADDRESS);
		addressFields.put(LOCALITY_FIELD_NAME, LOCALITY);
		addressFields.put(REGION_FIELD_NAME, REGION);
		addressFields.put(POSTAL_CODE_FIELD_NAME, POSTAL_CODE);
		addressFields.put(COUNTRY_FIELD_NAME, COUNTRY);
		AddressStandardClaim addressStandardClaim = new DefaultAddressStandardClaim.Builder(addressFields).build();
		assertThat(addressStandardClaim.getFormatted()).isEqualTo(FORMATTED);
		assertThat(addressStandardClaim.getStreetAddress()).isEqualTo(STREET_ADDRESS);
		assertThat(addressStandardClaim.getLocality()).isEqualTo(LOCALITY);
		assertThat(addressStandardClaim.getRegion()).isEqualTo(REGION);
		assertThat(addressStandardClaim.getPostalCode()).isEqualTo(POSTAL_CODE);
		assertThat(addressStandardClaim.getCountry()).isEqualTo(COUNTRY);
	}

}
