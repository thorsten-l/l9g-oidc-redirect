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
package l9g.oidc.redirect.config;

import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.http.HttpServletResponse;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Collection;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import l9g.oidc.redirect.LogMessage;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.client.oidc.userinfo.OidcUserRequest;
import org.springframework.security.oauth2.client.oidc.userinfo.OidcUserService;
import org.springframework.security.oauth2.client.oidc.web.logout.OidcClientInitiatedLogoutSuccessHandler;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.userinfo.OAuth2UserService;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.oidc.IdTokenClaimNames;
import org.springframework.security.oauth2.core.oidc.user.DefaultOidcUser;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.AuthenticationFailureHandler;
import org.springframework.security.web.authentication.logout.LogoutSuccessHandler;
import org.springframework.web.util.HtmlUtils;

/**
 * Secures the {@code /admin} area with its own OAuth2/OIDC client, which is
 * completely separate from the client used by the redirect flow itself.
 *
 * <p>
 * Everything outside of {@code /admin} keeps its previous behaviour: no
 * authentication and no CSRF protection, because {@code POST
 * /backchannel-logout} is called by the identity provider and cannot carry a
 * CSRF token.</p>
 *
 * <p>
 * The OAuth2 endpoints of the admin login are deliberately moved below
 * {@code /admin} so that they cannot collide with {@code GET /login} and
 * {@code GET /logout} of {@link
 * l9g.oidc.redirect.controller.RedirectController}.</p>
 *
 * @author Thorsten Ludewig (t.ludewig@gmail.com)
 */
@Configuration
@EnableWebSecurity
@Slf4j
@RequiredArgsConstructor
public class AdminSecurityConfig
{
  public static final String REGISTRATION_ID = "admin-idp";

  private final ClientRegistrationRepository clientRegistrationRepository;

  private final ObjectMapper objectMapper;

  @Value("${admin.required-role}")
  private String adminRequiredRole;

  @Value("${spring.security.oauth2.client.registration."
    + REGISTRATION_ID + ".client-id}")
  private String adminClientId;

  @Bean
  @Order(1)
  public SecurityFilterChain adminSecurityFilterChain(HttpSecurity http)
    throws Exception
  {
    log.info(LogMessage.build("adminSecurityFilterChain")
      .put("event", "admin-area-secured")
      .put("clientId", adminClientId)
      .put("requiredRole", adminRequiredRole)
      .toJsonString());

    http
      .securityMatcher("/admin/**")
      .authorizeHttpRequests(authorize -> authorize
      .anyRequest().hasRole(adminRequiredRole))
      .oauth2Login(oauth2 -> oauth2
      // send unauthenticated users straight to the provider instead of
      // letting spring security generate a login page at /login
      .loginPage("/admin/oauth2/authorization/" + REGISTRATION_ID)
      .authorizationEndpoint(endpoint -> endpoint
      .baseUri("/admin/oauth2/authorization"))
      .redirectionEndpoint(endpoint -> endpoint
      .baseUri("/admin/login/oauth2/code/*"))
      .userInfoEndpoint(endpoint -> endpoint
      .oidcUserService(adminOidcUserService()))
      .failureHandler(adminLoginFailureHandler()))
      .logout(logout -> logout
      .logoutUrl("/admin/logout")
      .logoutSuccessHandler(adminLogoutSuccessHandler()))
      .csrf(Customizer.withDefaults());

    return http.build();
  }

  /**
   * Everything that is not below /admin stays exactly as it was before the
   * admin ui was introduced.
   */
  @Bean
  @Order(2)
  public SecurityFilterChain publicSecurityFilterChain(HttpSecurity http)
    throws Exception
  {
    http
      .securityMatcher("/**")
      .authorizeHttpRequests(authorize -> authorize
      .anyRequest().permitAll())
      // POST /backchannel-logout is called by the identity provider and
      // cannot carry a csrf token
      .csrf(csrf -> csrf.disable())
      // without this spring security's LogoutFilter would swallow
      // GET /logout, which belongs to RedirectController. With csrf disabled
      // that filter matches GET as well, not just POST.
      .logout(logout -> logout.disable());

    return http.build();
  }

  /**
   * Maps the keycloak client roles of {@link #adminClientId} to
   * {@code ROLE_<name>} authorities, so that {@code hasRole(...)} can be used.
   *
   * <p>
   * Keycloak puts {@code resource_access} into the <b>access token</b>, not
   * into the id token. A {@code GrantedAuthoritiesMapper} cannot be used for
   * this, because it only sees the id token and the userinfo claims. Only the
   * user service receives the {@link OidcUserRequest} and with it the access
   * token.</p>
   *
   * <p>
   * The id token and the userinfo claims are still inspected afterwards, so a
   * deployment that additionally maps the roles into the id token keeps
   * working.</p>
   */
  private OAuth2UserService<OidcUserRequest, OidcUser> adminOidcUserService()
  {
    OidcUserService delegate = new OidcUserService();

    return userRequest ->
    {
      OidcUser user = delegate.loadUser(userRequest);

      Set<GrantedAuthority> authorities = new HashSet<>(user.getAuthorities());
      Set<String> roles = new HashSet<>(
        clientRoles(accessTokenClaims(userRequest)));

      roles.addAll(clientRoles(user.getIdToken().getClaims()));

      if(user.getUserInfo() != null)
      {
        roles.addAll(clientRoles(user.getUserInfo().getClaims()));
      }

      log.debug("client roles of {} = {}", adminClientId, roles);

      roles.forEach(role
        -> authorities.add(new SimpleGrantedAuthority("ROLE_" + role)));

      String nameAttributeKey = userRequest.getClientRegistration()
        .getProviderDetails().getUserInfoEndpoint()
        .getUserNameAttributeName();

      if(nameAttributeKey == null || nameAttributeKey.isBlank())
      {
        nameAttributeKey = IdTokenClaimNames.SUB;
      }

      return new DefaultOidcUser(authorities,
        user.getIdToken(), user.getUserInfo(), nameAttributeKey);
    };
  }

  /**
   * Decodes the access token payload without verifying its signature. That is
   * acceptable here because the token was just fetched from the token endpoint
   * over the back channel and never passed through the user agent - it is not
   * attacker controlled input.
   */
  private Map<String, Object> accessTokenClaims(OidcUserRequest userRequest)
  {
    String tokenValue = userRequest.getAccessToken().getTokenValue();
    String[] parts = tokenValue.split("\\.");

    if(parts.length != 3)
    {
      log.warn(LogMessage.build("accessTokenClaims")
        .put("event", "access-token-not-a-jwt")
        .put("clientId", adminClientId)
        .put("partCount", parts.length)
        .toJsonString());
      return Map.of();
    }

    try
    {
      String payload = new String(
        Base64.getUrlDecoder().decode(parts[1]), StandardCharsets.UTF_8);
      return objectMapper.readValue(payload, Map.class);
    }
    catch(Exception e)
    {
      log.error(LogMessage.build("accessTokenClaims")
        .put("event", "access-token-decode-failed")
        .put("clientId", adminClientId)
        .put("exception", e.getClass().getName())
        .put("message", e.getMessage())
        .toJsonString(), e);
      return Map.of();
    }
  }

  private Collection<String> clientRoles(Map<String, Object> claims)
  {
    if(claims != null
      && claims.get("resource_access") instanceof Map<?, ?> resourceAccess
      && resourceAccess.get(adminClientId) instanceof Map<?, ?> client
      && client.get("roles") instanceof Collection<?> roles)
    {
      return roles.stream()
        .filter(String.class::isInstance)
        .map(String.class::cast)
        .toList();
    }

    return List.of();
  }

  /**
   * Ends the login attempt with a readable error instead of bouncing back to
   * the authorization endpoint.
   *
   * <p>
   * This is not cosmetic. {@code loginPage} points at
   * {@code /admin/oauth2/authorization/…}, and spring security's default
   * failure handler redirects to {@code loginPage + "?error"}. That would start
   * a fresh login on every failure; with a live SSO session at the provider the
   * browser is handed a new code immediately and the pair loops until it gives
   * up with ERR_TOO_MANY_REDIRECTS - hiding the actual cause.</p>
   */
  private AuthenticationFailureHandler adminLoginFailureHandler()
  {
    return (request, response, exception) ->
    {
      LogMessage message = LogMessage.build("adminLoginFailureHandler")
        .put("event", "admin-login-failed")
        .put("exception", exception.getClass().getName())
        .put("message", exception.getMessage());

      String detail = "";

      if(exception instanceof OAuth2AuthenticationException oauth2Exception)
      {
        OAuth2Error error = oauth2Exception.getError();
        message
          .put("errorCode", error.getErrorCode())
          .put("errorDescription", error.getDescription())
          .put("errorUri", error.getUri());
        detail = error.getErrorCode();
      }

      log.error(message.toJsonString(), exception);

      response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
      response.setContentType("text/html;charset=UTF-8");
      response.getWriter().write("""
        <!DOCTYPE html><html lang="de"><head><meta charset="UTF-8">
        <title>Anmeldung fehlgeschlagen</title></head>
        <body style="font:15px/1.5 system-ui,sans-serif;padding:3rem;text-align:center">
        <h1 style="font-size:1.3rem">Anmeldung fehlgeschlagen</h1>
        <p>%s</p><p>Die Ursache steht im Anwendungslog.</p>
        <p><a href="/admin">erneut versuchen</a></p>
        </body></html>"""
        .formatted(HtmlUtils.htmlEscape(detail)));
    };
  }

  /**
   * RP initiated logout at the admin provider, returning to /admin afterwards.
   */
  private LogoutSuccessHandler adminLogoutSuccessHandler()
  {
    OidcClientInitiatedLogoutSuccessHandler handler =
      new OidcClientInitiatedLogoutSuccessHandler(clientRegistrationRepository);
    handler.setPostLogoutRedirectUri("{baseUrl}/admin");
    return handler;
  }

}
