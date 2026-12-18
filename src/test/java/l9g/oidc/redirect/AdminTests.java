package l9g.oidc.redirect;

import java.nio.file.Files;
import java.nio.file.Path;
import l9g.oidc.redirect.dto.RedirectServicesData.ServiceEntry;
import l9g.oidc.redirect.service.RedirectServicesStore;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.RequestPostProcessor;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.endsWith;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.oidcLogin;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.view;

/**
 * The admin ui behind spring security oauth2Login.
 */
@SpringBootTest
@AutoConfigureMockMvc
class AdminTests
{
  private static Path storeFile;

  @DynamicPropertySource
  static void properties(DynamicPropertyRegistry registry)
    throws Exception
  {
    storeFile = Files.createTempDirectory("redirect-admin")
      .resolve("redirect-services.json");
    registry.add("oidc.discovery-uri", IdpStub::discoveryUri);
    registry.add("redirect-services.store-file", storeFile::toString);
  }

  @Autowired
  private MockMvc mvc;

  @Autowired
  private RedirectServicesStore store;

  private static RequestPostProcessor admin()
  {
    return oidcLogin().authorities(new SimpleGrantedAuthority("ROLE_admin"));
  }

  @Test
  void anonymousUserIsSentToTheAdminProvider()
    throws Exception
  {
    mvc.perform(get("/admin"))
      .andExpect(status().is3xxRedirection())
      .andExpect(header().string("Location",
        endsWith("/admin/oauth2/authorization/admin-idp")));
  }

  @Test
  void authorizationRequestTargetsTheAdminProvider()
    throws Exception
  {
    mvc.perform(get("/admin/oauth2/authorization/admin-idp"))
      .andExpect(status().is3xxRedirection())
      .andExpect(header().string("Location",
        org.hamcrest.Matchers.startsWith(
          "https://admin-idp.test/realms/admin/protocol/openid-connect/auth")));
  }

  @Test
  void userWithoutRoleIsForbidden()
    throws Exception
  {
    mvc.perform(get("/admin").with(oidcLogin()))
      .andExpect(status().isForbidden());
  }

  @Test
  void adminSeesTheIndexWithAndWithoutTrailingSlash()
    throws Exception
  {
    mvc.perform(get("/admin").with(admin()))
      .andExpect(status().isOk())
      .andExpect(view().name("admin/index"));
    mvc.perform(get("/admin/").with(admin()))
      .andExpect(status().isOk())
      .andExpect(view().name("admin/index"));
  }

  @Test
  void postWithoutCsrfTokenIsRejected()
    throws Exception
  {
    mvc.perform(post("/admin/services").with(admin())
      .param("serviceId", "no-csrf")
      .param("serviceUri", "https://no-csrf.test/"))
      .andExpect(status().isForbidden());
  }

  @Test
  void adminCanSaveAndDeleteServices()
    throws Exception
  {
    mvc.perform(post("/admin/services").with(admin()).with(csrf())
      .param("serviceId", "new-svc")
      .param("serviceUri", "https://new.test/path")
      .param("enabled", "true")
      .param("name", "  New Service ")
      .param("description", "desc")
      .param("healthCheckEnabled", "true")
      .param("showOnHomePage", "true"))
      .andExpect(redirectedUrl("/admin"));

    assertThat(store.getData().services()).containsEntry("new-svc",
      new ServiceEntry("New Service", "desc", "https://new.test/path",
        true, true, true));
    assertThat(store.enabledServiceUri("new-svc"))
      .contains("https://new.test/path");
    assertThat(Files.readString(storeFile)).contains("\"new-svc\"");

    mvc.perform(post("/admin/services/new-svc/delete").with(admin()).with(csrf()))
      .andExpect(redirectedUrl("/admin"));
    assertThat(store.getData().services()).doesNotContainKey("new-svc");
  }

  @Test
  void invalidServiceUriIsNotSaved()
    throws Exception
  {
    mvc.perform(post("/admin/services").with(admin()).with(csrf())
      .param("serviceId", "evil")
      .param("serviceUri", "javascript:alert(1)"))
      .andExpect(redirectedUrl("/admin"));

    assertThat(store.getData().services()).doesNotContainKey("evil");
  }

  @Test
  void adminCanReplaceIdpHints()
    throws Exception
  {
    mvc.perform(post("/admin/idp-hints").with(admin()).with(csrf())
      .param("idpHints", "idp-a\nidp-c"))
      .andExpect(redirectedUrl("/admin"));

    assertThat(store.isValidIdpHint("idp-c")).isTrue();
    assertThat(store.isValidIdpHint("idp-b")).isFalse();
  }

}
