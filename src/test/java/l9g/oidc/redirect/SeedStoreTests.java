package l9g.oidc.redirect;

import java.nio.file.Files;
import java.nio.file.Path;
import l9g.oidc.redirect.service.RedirectServicesStore;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Without a store file the yaml configuration seeds the store once.
 */
@SpringBootTest
class SeedStoreTests
{
  private static Path storeFile;

  @DynamicPropertySource
  static void properties(DynamicPropertyRegistry registry)
    throws Exception
  {
    storeFile = Files.createTempDirectory("redirect-seed")
      .resolve("sub/dir/redirect-services.json");
    registry.add("oidc.discovery-uri", IdpStub::discoveryUri);
    registry.add("redirect-services.store-file", storeFile::toString);
  }

  @Autowired
  private RedirectServicesStore store;

  @Test
  void storeIsSeededFromConfigurationAndWritten()
    throws Exception
  {
    assertThat(store.getData().validIdpHints()).containsExactly("idp-a", "idp-b");
    assertThat(store.enabledServiceUri("svc1")).contains("https://svc1.test/start");
    assertThat(store.enabledServiceUri("svc-disabled")).isEmpty();
    assertThat(Files.readString(storeFile))
      .contains("\"svc1\"", "\"svc-disabled\"", "\"idp-a\"");
  }

  @Test
  void validationRejectsBadInput()
  {
    var entry = new l9g.oidc.redirect.dto.RedirectServicesData.ServiceEntry(
      "", "", "https://ok.test/", true, false, false);

    assertThatThrownBy(() -> store.saveService("bad id!", entry))
      .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> store.saveService("ok",
      new l9g.oidc.redirect.dto.RedirectServicesData.ServiceEntry(
        "", "", "ftp://ok.test/", true, false, false)))
      .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> store.saveService("ok",
      new l9g.oidc.redirect.dto.RedirectServicesData.ServiceEntry(
        "x".repeat(129), "", "https://ok.test/", true, false, false)))
      .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> store.deleteService("does-not-exist"))
      .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> store.saveIdpHints(java.util.List.of("bad hint!")))
      .isInstanceOf(IllegalArgumentException.class);
  }

}
