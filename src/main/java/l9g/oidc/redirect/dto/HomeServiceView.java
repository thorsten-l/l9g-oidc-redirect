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

/**
 * One entry of the public home page. Carries only what may be shown there -
 * notably <b>not</b> the target uri.
 *
 * @param name display name, falls back to the service id when unset
 * @param description free text, may be blank
 * @param healthCheckEnabled whether the status columns apply at all
 * @param healthy {@code null} while no probe has run yet
 * @param lastSeen preformatted {@code yyyy-MM-dd HH:mm:ss}, {@code null} if the
 * service was never reached
 * @param redirectUrl ready to use permalink of this service for the requested
 * {@code idp-hint}, {@code null} when the home page was called without one
 *
 * @author Thorsten Ludewig (t.ludewig@gmail.com)
 */
public record HomeServiceView(
  String name,
  String description,
  boolean healthCheckEnabled,
  Boolean healthy,
  String lastSeen,
  String redirectUrl)
  {
}
