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

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import java.util.List;
import java.util.Map;

/**
 * On disk representation of the editable redirect configuration.
 *
 * @author Thorsten Ludewig (t.ludewig@gmail.com)
 */
@JsonIgnoreProperties(ignoreUnknown = true)
public record RedirectServicesData(
  List<String> validIdpHints,
  Map<String, ServiceEntry> services)
  {
  /**
   * A single redirect target.
   *
   * <p>
   * Entries written before a field existed simply lack it in the json file;
   * jackson fills a {@code null} respectively {@code false}, which
   * {@code RedirectServicesStore} normalises on load.</p>
   *
   * @param name display name, may be blank
   * @param description free text, may be blank
   * @param serviceUri absolute http(s) URI the user is sent to after login
   * @param enabled disabled entries are kept but answered with 404
   * @param healthCheckEnabled marks the entry for health checking
   * @param showOnHomePage marks the entry for listing on the home page
   */
  @JsonIgnoreProperties(ignoreUnknown = true)
  public record ServiceEntry(
    String name,
    String description,
    String serviceUri,
    boolean enabled,
    boolean healthCheckEnabled,
    boolean showOnHomePage)
    {
  }

}
