/*
 * Copyright 2026 Thorsten Ludewig (t.ludewig@gmail.com).
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package l9g.oidc.redirect;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import l9g.oidc.redirect.dto.HomeJson;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import tools.jackson.databind.ObjectMapper;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.containsString;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.view;

/**
 * {@code GET /?format=json} - the home page as json.
 *
 * @author Thorsten Ludewig (t.ludewig@gmail.com)
 */
@SpringBootTest
@AutoConfigureMockMvc
class HomeJsonTests
{
  @DynamicPropertySource
  static void properties(DynamicPropertyRegistry registry)
    throws Exception
  {
    Path storeFile = Files.createTempDirectory("redirect-home-json")
      .resolve("redirect-services.json");
    // health checks off, so no probe leaves the test and the status is stable
    Files.writeString(storeFile, """
      {
        "validIdpHints" : [ "idp-a" ],
        "services" : {
          "zeta" : {
            "name" : "Zeta",
            "description" : "letzter",
            "serviceUri" : "https://secret-zeta.test/",
            "enabled" : true,
            "showOnHomePage" : true
          },
          "alpha" : {
            "name" : "",
            "description" : "erster",
            "serviceUri" : "https://secret-alpha.test/",
            "enabled" : true,
            "showOnHomePage" : true
          },
          "hidden" : {
            "name" : "Hidden",
            "serviceUri" : "https://secret-hidden.test/",
            "enabled" : true,
            "showOnHomePage" : false
          }
        }
      }""");
    registry.add("oidc.discovery-uri", IdpStub::discoveryUri);
    registry.add("redirect-services.store-file", storeFile::toString);
  }

  @Autowired
  private MockMvc mvc;

  @Autowired
  private ObjectMapper objectMapper;

  @Test
  void lastSeenIsAnIsoInstant()
  {
    String json = objectMapper.writeValueAsString(new HomeJson.Service(
      "a", "", true, true, Instant.parse("2026-12-18T10:15:30Z"), null));
    assertThat(json).contains("\"lastSeen\":\"2026-12-18T10:15:30Z\"");
  }

  @Test
  void jsonListsTheHomePageServicesWithPermalinks()
    throws Exception
  {
    mvc.perform(get("/").param("idp-hint", "idp-a").param("format", "json"))
      .andExpect(status().isOk())
      .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_JSON))
      .andExpect(jsonPath("$.idpHint").value("idp-a"))
      .andExpect(jsonPath("$.services", hasSize(2)))
      // blank name falls back to the service id, sorted by name
      .andExpect(jsonPath("$.services[0].name").value("alpha"))
      .andExpect(jsonPath("$.services[0].description").value("erster"))
      .andExpect(jsonPath("$.services[0].healthCheckEnabled").value(false))
      .andExpect(jsonPath("$.services[0].redirectUrl")
        .value("http://localhost/?service-id=alpha&idp-hint=idp-a"))
      .andExpect(jsonPath("$.services[1].name").value("Zeta"))
      // the target uri is never exposed
      .andExpect(content().string(not(containsString("secret-"))));
  }

  @Test
  void jsonWithoutIdpHintHasNoPermalinks()
    throws Exception
  {
    mvc.perform(get("/").param("format", "json"))
      .andExpect(status().isOk())
      .andExpect(jsonPath("$.idpHint").doesNotExist())
      .andExpect(jsonPath("$.services", hasSize(2)))
      .andExpect(jsonPath("$.services[0].redirectUrl").doesNotExist())
      // null attributes are left out, not written as "key": null
      .andExpect(content().string(not(containsString("null"))))
      .andExpect(content().string(not(containsString("\"idpHint\""))))
      .andExpect(content().string(not(containsString("\"redirectUrl\""))));
  }

  @Test
  void otherFormatsStayHtml()
    throws Exception
  {
    mvc.perform(get("/").param("idp-hint", "idp-a").param("format", "html"))
      .andExpect(status().isOk())
      .andExpect(view().name("home"));
  }

  @Test
  void serviceIdStillEntersTheRedirectFlow()
    throws Exception
  {
    mvc.perform(get("/")
      .param("service-id", "alpha")
      .param("idp-hint", "idp-a")
      .param("format", "json"))
      .andExpect(status().isFound());
  }

}
