package l9g.oidc.redirect.service;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class PKCETests
{
  @Test
  void challengeMatchesRfc7636Example()
    throws Exception
  {
    // RFC 7636, Appendix B
    assertThat(PKCE.generateCodeChallenge(
      "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"))
      .isEqualTo("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
  }

  @Test
  void verifierIsUrlSafeAndRandom()
  {
    String a = PKCE.generateCodeVerifier();
    String b = PKCE.generateCodeVerifier();
    assertThat(a).matches("[A-Za-z0-9_-]{43}").isNotEqualTo(b);
  }

}
