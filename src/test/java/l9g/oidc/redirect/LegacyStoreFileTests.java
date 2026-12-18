package l9g.oidc.redirect;

import java.nio.file.Files;
import java.nio.file.Path;
import l9g.oidc.redirect.dto.RedirectServicesData.ServiceEntry;
import l9g.oidc.redirect.service.RedirectServicesStore;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import tools.jackson.databind.ObjectMapper;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * A store file written by an older version (fields missing, unknown fields,
 * nulls) must still load with the Jackson 3 mapper of Spring Boot 4, and the
 * yaml seed must be ignored once the file exists.
 */
@SpringBootTest
class LegacyStoreFileTests
{
  private static Path storeFile;

  @DynamicPropertySource
  static void properties(DynamicPropertyRegistry registry)
    throws Exception
  {
    storeFile = Files.createTempDirectory("redirect-legacy")
      .resolve("redirect-services.json");
    Files.writeString(storeFile, """
      {
        "validIdpHints" : [ " idp-x ", "idp-x", "", "idp-y" ],
        "services" : {
          "old" : {
            "serviceUri" : "https://old.test/",
            "enabled" : true
          },
          "with-nulls" : {
            "name" : null,
            "description" : null,
            "serviceUri" : " https://nulls.test/ ",
            "enabled" : false,
            "healthCheckEnabled" : true,
            "showOnHomePage" : true,
            "removedField" : "ignored"
          },
          "incomplete" : {
            "enabled" : true
          }
        },
        "someFutureField" : 42
      }""");
    registry.add("oidc.discovery-uri", IdpStub::discoveryUri);
    registry.add("redirect-services.store-file", storeFile::toString);
  }

  @Autowired
  private RedirectServicesStore store;

  @Autowired
  private ObjectMapper objectMapper;

  @Test
  void legacyFileIsLoadedAndNormalised()
  {
    assertThat(store.getData().validIdpHints())
      .containsExactly("idp-x", "idp-y");
    assertThat(store.getData().services())
      .containsOnlyKeys("old", "with-nulls")
      .containsEntry("old",
        new ServiceEntry("", "", "https://old.test/", true, false, false))
      .containsEntry("with-nulls",
        new ServiceEntry("", "", "https://nulls.test/", false, true, true));

    // the seed from the yaml configuration is not used
    assertThat(store.isValidIdpHint("idp-a")).isFalse();
    assertThat(store.enabledServiceUri("svc1")).isEmpty();
    assertThat(store.enabledServiceUri("old")).contains("https://old.test/");
  }

  @Test
  void savedFileIsSortedAndReadable()
    throws Exception
  {
    store.saveService("a-first", new ServiceEntry(
      "A", "", "https://a.test/", true, false, false));

    String json = Files.readString(storeFile);
    assertThat(json.indexOf("\"a-first\"")).isLessThan(json.indexOf("\"old\""));
    assertThat(json).doesNotContain("someFutureField");

    var reread = objectMapper.readValue(storeFile.toFile(),
      l9g.oidc.redirect.dto.RedirectServicesData.class);
    assertThat(reread.services()).containsKeys("a-first", "old", "with-nulls");
    assertThat(Files.list(storeFile.getParent())
      .filter(p -> p.getFileName().toString().endsWith(".tmp"))).isEmpty();
  }

}
