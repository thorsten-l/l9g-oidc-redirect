package l9g.oidc.redirect.service;

import l9g.oidc.redirect.TestKeys;
import l9g.oidc.redirect.dto.JwksCerts;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.json.JsonMapper;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class JwtServiceTests
{
  private final JwtService jwtService = new JwtService();

  @BeforeEach
  void setUp()
    throws Exception
  {
    jwtService.setOauth2JwksCerts(JsonMapper.builder().build()
      .readValue(TestKeys.jwksJson(), JwksCerts.class));
  }

  @Test
  void decodesPayload()
    throws Exception
  {
    assertThat(jwtService.decodeJwtPayload(
      TestKeys.signedJwt("{\"sid\":\"s1\",\"sub\":\"u1\"}")))
      .containsEntry("sid", "s1")
      .containsEntry("sub", "u1");
  }

  @Test
  void rejectsMalformedToken()
  {
    assertThatThrownBy(() -> jwtService.decodeJwtPayload("a.b"))
      .isInstanceOf(RuntimeException.class);
  }

  @Test
  void validatesRs256Signature()
    throws Exception
  {
    String jwt = TestKeys.signedJwt("{\"sub\":\"u1\"}");
    assertThat(jwtService.validateJwtSignature(jwt)).isTrue();

    String[] parts = jwt.split("\\.");
    String tampered = parts[0] + "."
      + java.util.Base64.getUrlEncoder().withoutPadding()
        .encodeToString("{\"sub\":\"admin\"}".getBytes())
      + "." + parts[2];
    assertThat(jwtService.validateJwtSignature(tampered)).isFalse();
  }

}
