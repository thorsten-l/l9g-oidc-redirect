package l9g.oidc.redirect;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.cert.X509Certificate;
import java.util.Base64;

/**
 * Key material of the test identity provider (self signed, see
 * src/test/resources/idp-test.p12) and a helper to sign JWTs with it.
 */
public final class TestKeys
{
  public static final PrivateKey PRIVATE_KEY;

  public static final X509Certificate CERTIFICATE;

  static
  {
    try(InputStream in = TestKeys.class.getResourceAsStream("/idp-test.p12"))
    {
      KeyStore keyStore = KeyStore.getInstance("PKCS12");
      keyStore.load(in, "changeit".toCharArray());
      PRIVATE_KEY = (PrivateKey)keyStore.getKey("idp", "changeit".toCharArray());
      CERTIFICATE = (X509Certificate)keyStore.getCertificate("idp");
    }
    catch(Exception e)
    {
      throw new ExceptionInInitializerError(e);
    }
  }

  private TestKeys()
  {
  }

  public static String jwksJson()
    throws Exception
  {
    return """
      {"keys":[{"kid":"test-key","kty":"RSA","alg":"RS256","use":"sig",
      "x5c":["%s"]}]}"""
      .formatted(Base64.getEncoder().encodeToString(CERTIFICATE.getEncoded()));
  }

  public static String signedJwt(String payloadJson)
    throws Exception
  {
    String data = encode("{\"alg\":\"RS256\",\"typ\":\"JWT\",\"kid\":\"test-key\"}")
      + "." + encode(payloadJson);
    Signature signature = Signature.getInstance("SHA256withRSA");
    signature.initSign(PRIVATE_KEY);
    signature.update(data.getBytes(StandardCharsets.UTF_8));
    return data + "." + Base64.getUrlEncoder().withoutPadding()
      .encodeToString(signature.sign());
  }

  private static String encode(String value)
  {
    return Base64.getUrlEncoder().withoutPadding()
      .encodeToString(value.getBytes(StandardCharsets.UTF_8));
  }

}
