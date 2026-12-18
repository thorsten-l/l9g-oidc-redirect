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
package l9g.oidc.redirect.dto;

import com.fasterxml.jackson.annotation.JsonInclude;
import java.time.Instant;
import java.util.List;

/**
 * Json variant of the public home page ({@code GET /?format=json}). Carries
 * exactly what the html page shows - notably <b>not</b> the target uri.
 * Attributes that are {@code null} are left out of the json.
 *
 * @param version application version, omitted without build info
 * @param idpHint the requested {@code idp-hint}, omitted when none was given
 * @param services the entries flagged {@code showOnHomePage}, sorted by name
 *
 * @author Thorsten Ludewig (t.ludewig@gmail.com)
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record HomeJson(
  String version,
  String idpHint,
  List<Service> services)
  {
  /**
   * One listed service.
   *
   * @param name display name, falls back to the service id when unset
   * @param description free text, may be blank
   * @param healthCheckEnabled whether {@code healthy} and {@code lastSeen}
   * apply at all
   * @param healthy omitted while no probe has run yet
   * @param lastSeen last successful contact as ISO-8601 instant, omitted
   * if the service was never reached
   * @param redirectUrl ready to use permalink for the requested
   * {@code idp-hint}, omitted without one
   */
  @JsonInclude(JsonInclude.Include.NON_NULL)
  public record Service(
    String name,
    String description,
    boolean healthCheckEnabled,
    Boolean healthy,
    Instant lastSeen,
    String redirectUrl)
    {
  }

}
