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

import tools.jackson.core.JacksonException;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.json.JsonMapper;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Helpers for structured log messages. {@link #build} starts a fluent
 * key/value message that {@link #toJsonString()} serialises as a single JSON
 * object — field order is retained (LinkedHashMap), so {@code timestamp} and
 * {@code method} always come first.
 *
 * <p>
 * Used for every {@code info}, {@code warn} and {@code error} line in this
 * application so that Graylog can index the fields instead of matching on free
 * text. {@code debug} and {@code trace} stay human readable on purpose.</p>
 *
 * <p>
 * By convention every message carries an {@code event} field holding a stable
 * slug ({@code service-saved}, {@code invalid-idp-hint}, …). Query that field
 * in Graylog rather than the message text, which may be reworded.</p>
 *
 * @author Thorsten Ludewig (t.ludewig@gmail.com)
 */
public class LogMessage
{
  /**
   * Shared, immutable (thread-safe) Jackson mapper — LogMessage is used from
   * static context, so it cannot be injected.
   */
  private static final ObjectMapper MAPPER = JsonMapper.builder().build();

  private final Map<String, Object> fields = new LinkedHashMap<>();

  private LogMessage(){}

  /**
   * Starts a new message pre-populated with the current timestamp
   * (ISO-8601, UTC) and the enclosing method name — for log lines without
   * a customer context (schedulers, exception handlers, …).
   *
   * @param methodName name of the logging method
   *
   * @return a new builder instance for chaining {@link #put}
   */
  public static LogMessage build(String methodName)
  {
    LogMessage message = new LogMessage();
    message.fields.put("timestamp", Instant.now().toString());
    message.fields.put("method", methodName);
    return message;
  }

  /**
   * Adds one key/value pair; an existing key is overwritten in place.
   *
   * @return {@code this} for chaining
   */
  public LogMessage put(String name, Object value)
  {
    fields.put(name, value);
    return this;
  }

  /**
   * Serialises the collected fields as one JSON object in insertion order.
   */
  public String toJsonString()
  {
    try
    {
      return MAPPER.writeValueAsString(fields);
    }
    catch(JacksonException ex)
    {
      System.getLogger(LogMessage.class.getName()).log(System.Logger.Level.ERROR, (String)null, ex);
    }
    return null;
  }
}
