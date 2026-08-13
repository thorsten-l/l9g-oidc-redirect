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

import jakarta.servlet.http.HttpServletRequest;
import java.io.IOException;
import java.util.Arrays;
import java.util.List;
import l9g.oidc.redirect.LogMessage;
import l9g.oidc.redirect.dto.RedirectServicesData;
import l9g.oidc.redirect.dto.RedirectServicesData.ServiceEntry;
import l9g.oidc.redirect.service.RedirectServicesStore;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;
import org.springframework.web.servlet.support.RequestContextUtils;

/**
 * Editor for the redirect services and the valid idp hints.
 *
 * <p>
 * Access is restricted to holders of the configured admin client role, see
 * {@link l9g.oidc.redirect.config.AdminSecurityConfig}.</p>
 *
 * @author Thorsten Ludewig (t.ludewig@gmail.com)
 */
@Slf4j
@Controller
@RequestMapping("/admin")
@RequiredArgsConstructor
public class AdminController
{
  private final RedirectServicesStore redirectServicesStore;

  // both spellings: spring framework 6 no longer matches a trailing slash
  @GetMapping(
    {
      "", "/"
    })
  public String index(
    @RequestParam(name = "edit", required = false) String edit,
    @AuthenticationPrincipal OidcUser user,
    Model model)
  {
    RedirectServicesData data = redirectServicesStore.getData();

    model.addAttribute("services", data.services());
    model.addAttribute("idpHints", String.join("\n", data.validIdpHints()));
    model.addAttribute("username", username(user));

    ServiceEntry editEntry = edit == null ? null : data.services().get(edit);
    model.addAttribute("editId", editEntry == null ? "" : edit);
    model.addAttribute("editUri",
      editEntry == null ? "" : editEntry.serviceUri());
    model.addAttribute("editEnabled",
      editEntry != null && editEntry.enabled());
    model.addAttribute("editName",
      editEntry == null ? "" : editEntry.name());
    model.addAttribute("editDescription",
      editEntry == null ? "" : editEntry.description());
    model.addAttribute("editHealthCheckEnabled",
      editEntry != null && editEntry.healthCheckEnabled());
    model.addAttribute("editShowOnHomePage",
      editEntry != null && editEntry.showOnHomePage());

    return "admin/index";
  }

  @PostMapping("/services")
  public String saveService(
    @RequestParam("serviceId") String serviceId,
    @RequestParam("serviceUri") String serviceUri,
    @RequestParam(name = "enabled", defaultValue = "false") boolean enabled,
    @RequestParam(name = "name", defaultValue = "") String name,
    @RequestParam(name = "description", defaultValue = "") String description,
    @RequestParam(name = "healthCheckEnabled",
      defaultValue = "false") boolean healthCheckEnabled,
    @RequestParam(name = "showOnHomePage",
      defaultValue = "false") boolean showOnHomePage,
    @AuthenticationPrincipal OidcUser user,
    RedirectAttributes redirectAttributes)
    throws IOException
  {
    log.info(LogMessage.build("saveService")
      .put("event", "service-save-requested")
      .put("user", username(user))
      .put("serviceId", serviceId)
      .put("serviceUri", serviceUri)
      .put("enabled", enabled)
      .put("name", name)
      .put("healthCheckEnabled", healthCheckEnabled)
      .put("showOnHomePage", showOnHomePage)
      .toJsonString());

    redirectServicesStore.saveService(serviceId, new ServiceEntry(
      name, description, serviceUri, enabled,
      healthCheckEnabled, showOnHomePage));
    redirectAttributes.addFlashAttribute("message",
      "Dienst '" + serviceId.trim() + "' gespeichert.");
    return "redirect:/admin";
  }

  @PostMapping("/services/{serviceId}/delete")
  public String deleteService(
    @PathVariable("serviceId") String serviceId,
    @AuthenticationPrincipal OidcUser user,
    RedirectAttributes redirectAttributes)
    throws IOException
  {
    log.info(LogMessage.build("deleteService")
      .put("event", "service-delete-requested")
      .put("user", username(user))
      .put("serviceId", serviceId)
      .toJsonString());
    redirectServicesStore.deleteService(serviceId);
    redirectAttributes.addFlashAttribute("message",
      "Dienst '" + serviceId + "' gelöscht.");
    return "redirect:/admin";
  }

  @PostMapping("/idp-hints")
  public String saveIdpHints(
    @RequestParam(name = "idpHints", defaultValue = "") String idpHints,
    @AuthenticationPrincipal OidcUser user,
    RedirectAttributes redirectAttributes)
    throws IOException
  {
    List<String> hints = Arrays.stream(idpHints.split("[,\\s]+"))
      .filter(hint ->  ! hint.isBlank())
      .toList();

    log.info(LogMessage.build("saveIdpHints")
      .put("event", "idp-hints-save-requested")
      .put("user", username(user))
      .put("idpHints", hints)
      .toJsonString());
    redirectServicesStore.saveIdpHints(hints);
    redirectAttributes.addFlashAttribute("message", "IdP-Hints gespeichert.");
    return "redirect:/admin";
  }

  /**
   * Note: a {@code RedirectAttributes} parameter would be useless here. Its
   * flash attributes are copied into the output flash map by
   * {@code RequestMappingHandlerAdapter}, which is not involved in exception
   * handling, so they would be dropped without a trace. Writing to the output
   * flash map directly is what actually survives the redirect.
   */
  @ExceptionHandler(
    {
      IllegalArgumentException.class, IOException.class
    })
  public String handleFailure(Exception e, HttpServletRequest request)
  {
    String message;

    if(e instanceof IOException)
    {
      log.error(LogMessage.build("handleFailure")
        .put("event", "store-write-failed")
        .put("requestUri", request.getRequestURI())
        .put("exception", e.getClass().getName())
        .put("message", e.getMessage())
        .toJsonString(), e);
      message = "Speichern fehlgeschlagen: " + e.getMessage();
    }
    else
    {
      log.warn(LogMessage.build("handleFailure")
        .put("event", "admin-input-rejected")
        .put("requestUri", request.getRequestURI())
        .put("message", e.getMessage())
        .toJsonString());
      message = e.getMessage();
    }

    RequestContextUtils.getOutputFlashMap(request).put("error", message);
    return "redirect:/admin";
  }

  private String username(OidcUser user)
  {
    return user == null ? "unknown" : user.getPreferredUsername();
  }

}
