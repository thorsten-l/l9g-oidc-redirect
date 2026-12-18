package l9g.oidc.redirect;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import l9g.oidc.redirect.service.PKCE;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.web.util.UriComponents;
import org.springframework.web.util.UriComponentsBuilder;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.view;

/**
 * The hand rolled authorization code + PKCE flow against the IdP stub.
 */
@SpringBootTest
@AutoConfigureMockMvc
class RedirectFlowTests
{
  @DynamicPropertySource
  static void properties(DynamicPropertyRegistry registry)
    throws Exception
  {
    Path dir = Files.createTempDirectory("redirect-flow");
    registry.add("oidc.discovery-uri", IdpStub::discoveryUri);
    registry.add("redirect-services.store-file",
      () -> dir.resolve("redirect-services.json").toString());
  }

  @Autowired
  private MockMvc mvc;

  private UriComponents startLogin(MockHttpSession session, String serviceId)
    throws Exception
  {
    String location = mvc.perform(get("/")
      .param("service-id", serviceId)
      .param("idp-hint", "idp-a")
      .session(session))
      .andExpect(status().isFound())
      .andReturn().getResponse().getHeader("Location");
    return UriComponentsBuilder.fromUriString(location).build();
  }

  @Test
  void entryPointRedirectsToAuthorizationEndpointWithPkce()
    throws Exception
  {
    MockHttpSession session = new MockHttpSession();
    UriComponents uri = startLogin(session, "svc1");
    Map<String, String> query = uri.getQueryParams().toSingleValueMap();

    assertThat(uri.toUriString()).startsWith(IdpStub.issuer() + "/auth?");
    assertThat(query)
      .containsEntry("client_id", "redirect-client")
      .containsEntry("response_type", "code")
      .containsEntry("redirect_uri", "https://redirect.test/login")
      .containsEntry("scope", "openid%20profile")
      .containsEntry("code_challenge_method", "S256")
      .containsEntry("kc_idp_hint", "idp-a")
      .containsKeys("state", "code_challenge");

    String verifier = (String)session.getAttribute("oauth2CodeVerifier");
    assertThat(query.get("code_challenge"))
      .isEqualTo(PKCE.generateCodeChallenge(verifier));
  }

  @Test
  void unknownIdpHintIsRejected()
    throws Exception
  {
    mvc.perform(get("/")
      .param("service-id", "svc1")
      .param("idp-hint", "unknown"))
      .andExpect(status().isNotFound());
  }

  @Test
  void callbackExchangesCodeAndRedirectsToService()
    throws Exception
  {
    MockHttpSession session = new MockHttpSession();
    String state = startLogin(session, "svc1")
      .getQueryParams().getFirst("state");

    mvc.perform(get("/login")
      .param("code", "code-1")
      .param("state", state)
      .session(session))
      .andExpect(status().isFound())
      .andExpect(header().string("Location", "https://svc1.test/start"));

    Map<String, String> tokenRequest = IdpStub.lastTokenRequest();
    assertThat(tokenRequest)
      .containsEntry("grant_type", "authorization_code")
      .containsEntry("code", "code-1")
      .containsEntry("client_id", "redirect-client")
      .containsEntry("client_secret", "redirect-secret")
      .containsEntry("redirect_uri", "https://redirect.test/login")
      .containsKey("code_verifier");
  }

  @Test
  void callbackWithWrongStateIsRejected()
    throws Exception
  {
    MockHttpSession session = new MockHttpSession();
    startLogin(session, "svc1");

    mvc.perform(get("/login")
      .param("code", "code-2")
      .param("state", "forged")
      .session(session))
      .andExpect(status().isNotFound());
  }

  @Test
  void callbackWithErrorIsRejected()
    throws Exception
  {
    mvc.perform(get("/login")
      .param("error", "access_denied")
      .param("error_description", "user cancelled"))
      .andExpect(status().isNotFound());
  }

  @Test
  void disabledServiceIsRejectedAfterLogin()
    throws Exception
  {
    MockHttpSession session = new MockHttpSession();
    String state = startLogin(session, "svc-disabled")
      .getQueryParams().getFirst("state");

    mvc.perform(get("/login")
      .param("code", "code-3")
      .param("state", state)
      .session(session))
      .andExpect(status().isNotFound());
  }

  @Test
  void backchannelLogoutInvalidatesTheSession()
    throws Exception
  {
    MockHttpSession session = new MockHttpSession();
    String state = startLogin(session, "svc1")
      .getQueryParams().getFirst("state");
    mvc.perform(get("/login")
      .param("code", "code-4")
      .param("state", state)
      .session(session))
      .andExpect(status().isFound());

    mvc.perform(post("/backchannel-logout")
      .content(TestKeys.signedJwt("{\"sid\":\"sid-code-4\"}")))
      .andExpect(status().isOk());

    assertThat(session.isInvalid()).isTrue();
  }

  @Test
  void logoutInvalidatesTheLocalSession()
    throws Exception
  {
    MockHttpSession session = new MockHttpSession();
    mvc.perform(get("/logout").session(session))
      .andExpect(status().isOk());
    assertThat(session.isInvalid()).isTrue();
  }

  @Test
  void homePageIsPublic()
    throws Exception
  {
    mvc.perform(get("/"))
      .andExpect(status().isOk())
      .andExpect(view().name("home"));
    mvc.perform(get("/").param("idp-hint", "idp-a"))
      .andExpect(status().isOk())
      .andExpect(view().name("home"));
  }

}
