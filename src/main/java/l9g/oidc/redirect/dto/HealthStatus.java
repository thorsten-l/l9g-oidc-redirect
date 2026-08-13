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

import java.time.Instant;

/**
 * Result of the latest health check of one service. Lives in memory only and is
 * never written to the store.
 *
 * @param healthy outcome of the most recent probe
 * @param lastSeen when the service last answered successfully, which is kept
 * across failures so that an unreachable service still shows how long it has
 * been gone. {@code null} until the first successful probe.
 *
 * @author Thorsten Ludewig (t.ludewig@gmail.com)
 */
public record HealthStatus(
  boolean healthy,
  Instant lastSeen)
  {
}
