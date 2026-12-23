/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.saml2.core;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Properties;
import java.util.ServiceLoader;
import java.util.zip.Deflater;
import java.util.zip.DeflaterOutputStream;
import java.util.zip.Inflater;
import java.util.zip.InflaterOutputStream;

import org.opensaml.core.config.ConfigurationService;
import org.opensaml.core.config.InitializationException;
import org.opensaml.core.config.Initializer;
import org.opensaml.core.config.provider.PropertiesAdapter;
import org.opensaml.security.config.GlobalNamedCurveRegistryInitializer;
import org.opensaml.xmlsec.config.impl.DefaultSecurityConfigurationBootstrap;
import org.springframework.security.saml2.Saml2Exception;

import static org.opensaml.xmlsec.config.impl.DefaultSecurityConfigurationBootstrap.CONFIG_PROPERTY_ECDH_DEFAULT_KDF;

public final class Saml2Utils {

	private Saml2Utils() {
	}

	public static String samlEncode(byte[] b) {
		return Base64.getEncoder().encodeToString(b);
	}

	public static byte[] samlDecode(String s) {
		return Base64.getMimeDecoder().decode(s);
	}

	public static byte[] samlDeflate(String s) {
		try {
			ByteArrayOutputStream out = new ByteArrayOutputStream();
			DeflaterOutputStream deflaterOutputStream = new DeflaterOutputStream(out,
					new Deflater(Deflater.DEFLATED, true));
			deflaterOutputStream.write(s.getBytes(StandardCharsets.UTF_8));
			deflaterOutputStream.finish();
			return out.toByteArray();
		}
		catch (IOException ex) {
			throw new Saml2Exception("Unable to deflate string", ex);
		}
	}

	public static String samlInflate(byte[] b) {
		try {
			ByteArrayOutputStream out = new ByteArrayOutputStream();
			InflaterOutputStream inflaterOutputStream = new InflaterOutputStream(out, new Inflater(true));
			inflaterOutputStream.write(b);
			inflaterOutputStream.finish();
			return out.toString(StandardCharsets.UTF_8.name());
		}
		catch (IOException ex) {
			throw new Saml2Exception("Unable to inflate string", ex);
		}
	}

	public static void fipsCompliantOpenSamlInit() {
		Properties props = new Properties();
		props.setProperty(CONFIG_PROPERTY_ECDH_DEFAULT_KDF, DefaultSecurityConfigurationBootstrap.PBKDF2);
		ConfigurationService.setDefaultConfigurationPropertiesSource(() -> new PropertiesAdapter(props));
		Class<?> toSkip = GlobalNamedCurveRegistryInitializer.class;
		ServiceLoader.load(Initializer.class).stream()
				.filter(provider -> provider.type() != toSkip)
				.forEach(Saml2Utils::init);
	}

	private static void init(ServiceLoader.Provider<Initializer> provider) {
		try {
			provider.get().init();
		} catch (InitializationException ex) {
			throw new Saml2Exception(ex);
		}
	}
}
