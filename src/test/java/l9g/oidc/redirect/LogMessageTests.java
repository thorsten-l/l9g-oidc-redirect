package l9g.oidc.redirect;

import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.json.JsonMapper;

import static org.assertj.core.api.Assertions.assertThat;

class LogMessageTests
{
  @Test
  void producesJsonInInsertionOrder()
  {
    String json = LogMessage.build("someMethod")
      .put("event", "service-saved")
      .put("count", 3)
      .put("enabled", true)
      .put("hints", List.of("a", "b"))
      .put("nothing", null)
      .toJsonString();

    assertThat(json).startsWith("{\"timestamp\":\"")
      .contains("\"method\":\"someMethod\",\"event\":\"service-saved\","
        + "\"count\":3,\"enabled\":true,\"hints\":[\"a\",\"b\"],\"nothing\":null}");

    Map<?, ?> parsed = JsonMapper.builder().build().readValue(json, Map.class);
    assertThat(parsed.get("timestamp").toString()).endsWith("Z");
  }

}
