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
package l9g.oidc.redirect.controller;

import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import l9g.oidc.redirect.dto.HealthStatus;
import l9g.oidc.redirect.dto.HomeJson;
import l9g.oidc.redirect.dto.HomeServiceView;
import l9g.oidc.redirect.dto.RedirectServicesData.ServiceEntry;
import l9g.oidc.redirect.service.HealthCheckService;
import l9g.oidc.redirect.service.RedirectServicesStore;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.info.BuildProperties;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseBody;
import org.springframework.web.servlet.support.ServletUriComponentsBuilder;
import org.springframework.web.util.UriComponentsBuilder;

/**
 * Landing page for a bare {@code GET /}, listing the services flagged with
 * {@code showOnHomePage}.
 *
 * <p>
 * Without it the request would hit
 * {@link RedirectController#redirect(String, String,
 * jakarta.servlet.http.HttpSession, org.springframework.ui.Model)} and fail,
 * because {@code service-id} and {@code idp-hint} are mandatory there. That
 * handler is therefore restricted to requests that actually carry a
 * {@code service-id}.</p>
 *
 * <p>
 * This page is public. Only the name, the description and - where health
 * checking is on - the reachability are exposed, never the target uri.</p>
 *
 * <p>
 * {@code format=json} returns the same content as {@link HomeJson}.</p>
 *
 * @author Thorsten Ludewig (t.ludewig@gmail.com)
 */
@Slf4j
@Controller
@RequiredArgsConstructor
public class HomeController
{
  private static final DateTimeFormatter LAST_SEEN_FORMAT =
    DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss")
      .withZone(ZoneId.systemDefault());

  private final RedirectServicesStore redirectServicesStore;

  private final HealthCheckService healthCheckService;

  /**
   * Optional on purpose: the bean only exists when
   * {@code META-INF/build-info.properties} is on the classpath, which the
   * spring boot maven plugin generates. A run without it must not fail, the
   * version is then simply omitted.
   */
  private final ObjectProvider<BuildProperties> buildProperties;

  @GetMapping("/")
  public String home(
    @RequestParam(name = "idp-hint", required = false) String idpHint,
    Model model)
  {
    List<HomeServiceView> services = services(idpHint).stream()
      .map(this :: toView)
      .toList();

    log.debug("home with {} service(s), idpHint={}", services.size(), idpHint);
    model.addAttribute("version", version());
    model.addAttribute("services", services);
    return "home";
  }

  /**
   * The same content as {@link #home(String, Model)} as json, for scripts and
   * monitoring.
   *
   * <p>
   * {@code !service-id} keeps this mapping disjoint from the entry point of
   * the redirect flow: a request carrying both parameters would otherwise match
   * two handlers equally well and fail as ambiguous.</p>
   */
  @ResponseBody
  @GetMapping(path = "/", params =
  {
    "format=json", "!service-id"
  }, produces = MediaType.APPLICATION_JSON_VALUE)
  public HomeJson homeJson(
    @RequestParam(name = "idp-hint", required = false) String idpHint)
  {
    List<HomeJson.Service> services = services(idpHint);
    log.debug("home json with {} service(s), idpHint={}",
      services.size(), idpHint);
    return new HomeJson(version(), blankToNull(idpHint), services);
  }

  /**
   * Collects the entries flagged {@code showOnHomePage}, sorted by name, with
   * their health status and - if an idp hint was given - their permalink.
   */
  private List<HomeJson.Service> services(String idpHint)
  {
    Map<String, HealthStatus> status = healthCheckService.getStatusById();

    // absolute, so the shown link can be copied elsewhere. Resolves to https
    // behind the reverse proxy thanks to server.forward-headers-strategy
    String baseUrl = ServletUriComponentsBuilder
      .fromCurrentContextPath().build().toUriString();
    String hint = blankToNull(idpHint);

    return redirectServicesStore.getData().services().entrySet().stream()
      .filter(entry -> entry.getValue().showOnHomePage())
      .map(entry -> toService(entry.getKey(), entry.getValue(),
      status.get(entry.getKey()),
      hint == null ? null : redirectUrl(baseUrl, entry.getKey(), hint)))
      .sorted(Comparator.comparing(
        HomeJson.Service :: name, String.CASE_INSENSITIVE_ORDER))
      .toList();
  }

  private String version()
  {
    BuildProperties build = buildProperties.getIfAvailable();
    return build == null ? null : build.getVersion();
  }

  private static String blankToNull(String value)
  {
    return value == null || value.isBlank() ? null : value;
  }

  /**
   * Builds the permalink a user would bookmark: the entry point of this service
   * with both query parameters.
   *
   * <p>
   * {@code encode()} matters - the idp hint arrives straight from the query
   * string and is not validated here, so it may contain anything.</p>
   */
  private String redirectUrl(String baseUrl, String serviceId, String idpHint)
  {
    return UriComponentsBuilder.fromUriString(baseUrl)
      .path("/")
      .queryParam("service-id", serviceId)
      .queryParam("idp-hint", idpHint)
      .encode()
      .toUriString();
  }

  private HomeJson.Service toService(String serviceId, ServiceEntry entry,
    HealthStatus status, String redirectUrl)
  {
    // an entry without a name would render as an empty row
    String name = entry.name() == null || entry.name().isBlank()
      ? serviceId : entry.name();

    return new HomeJson.Service(
      name,
      entry.description(),
      entry.healthCheckEnabled(),
      status == null ? null : status.healthy(),
      status == null ? null : status.lastSeen(),
      redirectUrl);
  }

  private HomeServiceView toView(HomeJson.Service service)
  {
    return new HomeServiceView(
      service.name(),
      service.description(),
      service.healthCheckEnabled(),
      service.healthy(),
      service.lastSeen() == null
      ? null : LAST_SEEN_FORMAT.format(service.lastSeen()),
      service.redirectUrl());
  }

}
