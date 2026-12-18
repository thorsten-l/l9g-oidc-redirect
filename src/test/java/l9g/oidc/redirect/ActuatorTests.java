package l9g.oidc.redirect;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalManagementPort;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Starts the embedded server and checks the actuator endpoints on the
 * separate management port.
 */
@SpringBootTest(
  webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
  properties = "management.server.port=0")
class ActuatorTests
{
  @org.springframework.test.context.DynamicPropertySource
  static void properties(org.springframework.test.context.DynamicPropertyRegistry registry)
    throws Exception
  {
    java.nio.file.Path dir = java.nio.file.Files.createTempDirectory("redirect-actuator");
    registry.add("oidc.discovery-uri", IdpStub::discoveryUri);
    registry.add("redirect-services.store-file",
      () -> dir.resolve("redirect-services.json").toString());
  }

  @LocalManagementPort
  private int managementPort;

  @Test
  void healthAndInfoAreExposedOnManagementPort()
    throws Exception
  {
    try(HttpClient client = HttpClient.newHttpClient())
    {
      HttpResponse<String> health = get(client, "/actuator/health");
      assertThat(health.statusCode()).isEqualTo(200);
      // the docker healthcheck greps for UP
      assertThat(health.body()).contains("\"status\":\"UP\"");

      HttpResponse<String> info = get(client, "/actuator/info");
      assertThat(info.statusCode()).isEqualTo(200);
      assertThat(info.body()).contains("\"build\"", "\"version\"", "\"artifact\"");
      // Laufzeit-Infos (management.info.java/os/process.enabled)
      assertThat(info.body()).contains("\"java\"", "\"jvm\"", "\"os\"", "\"process\"", "\"pid\"");

      // everything else stays hidden
      assertThat(get(client, "/actuator/env").statusCode()).isEqualTo(404);
    }
  }

  private HttpResponse<String> get(HttpClient client, String path)
    throws Exception
  {
    return client.send(
      HttpRequest.newBuilder(URI.create(
        "http://localhost:" + managementPort + path)).build(),
      HttpResponse.BodyHandlers.ofString());
  }

}
