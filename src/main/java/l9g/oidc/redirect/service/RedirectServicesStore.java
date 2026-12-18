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
package l9g.oidc.redirect.service;

import tools.jackson.core.JacksonException;
import tools.jackson.databind.ObjectMapper;
import jakarta.annotation.PostConstruct;
import java.io.IOException;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;
import java.util.concurrent.locks.ReentrantReadWriteLock;
import java.util.regex.Pattern;
import l9g.oidc.redirect.LogMessage;
import l9g.oidc.redirect.config.RedirectServicesConfig;
import l9g.oidc.redirect.dto.RedirectServicesData;
import l9g.oidc.redirect.dto.RedirectServicesData.ServiceEntry;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

/**
 * Holds the editable redirect configuration and persists it as a human readable
 * JSON file.
 *
 * <p>
 * The file is the authoritative source at runtime. If it does not exist yet it
 * is seeded once from the {@code valid-idp-hints} and {@code redirect-services}
 * properties of {@code config.yaml}, so an existing installation keeps working
 * without a manual migration step.</p>
 *
 * <p>
 * Writes go to a temporary file in the same directory and are moved into place
 * atomically, so a crash during a save cannot leave a truncated file behind.</p>
 *
 * @author Thorsten Ludewig (t.ludewig@gmail.com)
 */
@Service
@Slf4j
@RequiredArgsConstructor
public class RedirectServicesStore
{
  private static final Pattern ID_PATTERN =
    Pattern.compile("^[A-Za-z0-9._-]{1,64}$");

  private static final int MAX_NAME_LENGTH = 128;

  private static final int MAX_DESCRIPTION_LENGTH = 512;

  private final RedirectServicesConfig redirectServicesConfig;

  private final ObjectMapper objectMapper;

  private final ReentrantReadWriteLock lock = new ReentrantReadWriteLock();

  /**
   * Default deliberately inside {@code data/}: that is the directory mounted
   * into the container, next to config.yaml and secret.bin. A bare file name
   * would land in the working directory, which is the container's writable
   * layer - the file would be invisible on the host and silently lost on every
   * recreation of the container.
   */
  @Value("${redirect-services.store-file:data/redirect-services.json}")
  private String storeFile;

  @Value("${valid-idp-hints:}")
  private List<String> seedIdpHints;

  private Path storePath;

  private List<String> validIdpHints = List.of();

  private Map<String, ServiceEntry> services = Map.of();

  @PostConstruct
  private void initialize()
    throws IOException
  {
    storePath = Path.of(storeFile).toAbsolutePath();

    if(Files.exists(storePath))
    {
      RedirectServicesData data =
        objectMapper.readValue(storePath.toFile(), RedirectServicesData.class);
      validIdpHints = sanitizeIdpHints(data.validIdpHints());
      services = sanitizeServices(data.services());
      log.info(LogMessage.build("initialize")
        .put("event", "store-loaded")
        .put("storePath", storePath.toString())
        .put("serviceCount", services.size())
        .put("idpHintCount", validIdpHints.size())
        .toJsonString());
    }
    else
    {
      validIdpHints = sanitizeIdpHints(seedIdpHints);
      services = seedServices();
      log.info(LogMessage.build("initialize")
        .put("event", "store-seeded-from-configuration")
        .put("storePath", storePath.toString())
        .put("serviceCount", services.size())
        .put("idpHintCount", validIdpHints.size())
        .toJsonString());
      write();
    }
  }

  // read /////////////////////////////////////////////////////////////////////
  public RedirectServicesData getData()
  {
    lock.readLock().lock();
    try
    {
      // both fields are already immutable and are replaced, never mutated
      return new RedirectServicesData(validIdpHints, services);
    }
    finally
    {
      lock.readLock().unlock();
    }
  }

  public boolean isValidIdpHint(String idpHint)
  {
    lock.readLock().lock();
    try
    {
      return validIdpHints.contains(idpHint);
    }
    finally
    {
      lock.readLock().unlock();
    }
  }

  /**
   * @param serviceId id taken from the {@code service-id} request parameter
   * @return the target uri, or empty if the id is unknown or disabled
   */
  public Optional<String> enabledServiceUri(String serviceId)
  {
    lock.readLock().lock();
    try
    {
      ServiceEntry entry = services.get(serviceId);
      return (entry != null && entry.enabled())
        ? Optional.of(entry.serviceUri()) : Optional.empty();
    }
    finally
    {
      lock.readLock().unlock();
    }
  }

  // write ////////////////////////////////////////////////////////////////////
  public void saveService(String serviceId, ServiceEntry entry)
    throws IOException
  {
    String id = requireValidId(serviceId, "service id");
    ServiceEntry sanitized = sanitizeEntry(entry, true);

    lock.writeLock().lock();
    try
    {
      Map<String, ServiceEntry> updated = new TreeMap<>(services);
      updated.put(id, sanitized);
      services = Collections.unmodifiableMap(updated);
      write();
      log.info(LogMessage.build("saveService")
        .put("event", "service-saved")
        .put("serviceId", id)
        .put("serviceUri", sanitized.serviceUri())
        .put("enabled", sanitized.enabled())
        .put("name", sanitized.name())
        .put("healthCheckEnabled", sanitized.healthCheckEnabled())
        .put("showOnHomePage", sanitized.showOnHomePage())
        .put("serviceCount", services.size())
        .toJsonString());
    }
    finally
    {
      lock.writeLock().unlock();
    }
  }

  public void deleteService(String serviceId)
    throws IOException
  {
    lock.writeLock().lock();
    try
    {
      Map<String, ServiceEntry> updated = new TreeMap<>(services);
      if(updated.remove(serviceId) == null)
      {
        throw new IllegalArgumentException(
          "unknown service id '" + serviceId + "'");
      }
      services = Collections.unmodifiableMap(updated);
      write();
      log.info(LogMessage.build("deleteService")
        .put("event", "service-deleted")
        .put("serviceId", serviceId)
        .put("serviceCount", services.size())
        .toJsonString());
    }
    finally
    {
      lock.writeLock().unlock();
    }
  }

  public void saveIdpHints(List<String> idpHints)
    throws IOException
  {
    List<String> sanitized = sanitizeIdpHints(idpHints);
    for(String hint : sanitized)
    {
      requireValidId(hint, "idp hint");
    }

    lock.writeLock().lock();
    try
    {
      validIdpHints = sanitized;
      write();
      log.info(LogMessage.build("saveIdpHints")
        .put("event", "idp-hints-saved")
        .put("idpHints", sanitized)
        .toJsonString());
    }
    finally
    {
      lock.writeLock().unlock();
    }
  }

  // internals ////////////////////////////////////////////////////////////////
  /**
   * Serializes the current state. Must be called while holding the write lock,
   * or from {@link #initialize()} before the bean is published.
   */
  private void write()
    throws IOException
  {
    Path directory = storePath.getParent();
    if(directory != null)
    {
      Files.createDirectories(directory);
    }
    else
    {
      directory = Path.of(".");
    }

    Path temp = Files.createTempFile(directory, ".redirect-services", ".tmp");
    try
    {
      objectMapper
        .writerWithDefaultPrettyPrinter()
        .writeValue(temp.toFile(),
          new RedirectServicesData(validIdpHints, services));

      Files.move(temp, storePath,
        StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
    }
    catch(IOException | JacksonException e)
    {
      Files.deleteIfExists(temp);
      throw e;
    }
  }

  private Map<String, ServiceEntry> seedServices()
  {
    Map<String, RedirectServicesConfig.ServiceConfig> seed =
      redirectServicesConfig.getMap();

    if(seed == null || seed.isEmpty())
    {
      return Map.of();
    }

    // config.yaml only ever knew the uri and the enabled flag
    Map<String, ServiceEntry> result = new TreeMap<>();
    seed.forEach((id, config) -> result.put(id, new ServiceEntry(
      "", "", config.getServiceUri(), config.isEnabled(), false, false)));
    return Collections.unmodifiableMap(result);
  }

  private Map<String, ServiceEntry> sanitizeServices(
    Map<String, ServiceEntry> input)
  {
    if(input == null || input.isEmpty())
    {
      return Map.of();
    }

    Map<String, ServiceEntry> result = new TreeMap<>();
    input.forEach((id, entry) ->
    {
      if(id == null || entry == null || entry.serviceUri() == null)
      {
        log.warn(LogMessage.build("sanitizeServices")
          .put("event", "incomplete-service-entry-skipped")
          .put("serviceId", id)
          .toJsonString());
      }
      else
      {
        // no uri validation on load: an entry written by an older version
        // must not keep the application from starting
        result.put(id, sanitizeEntry(entry, false));
      }
    });
    return Collections.unmodifiableMap(result);
  }

  /**
   * Normalises the free text fields so that neither {@code null} nor untrimmed
   * values ever reach the json file.
   *
   * @param strict {@code true} for input coming from the admin ui: the uri and
   * the field lengths are enforced. {@code false} when reading an existing
   * file, where a rejected value must not keep the application from starting.
   */
  private ServiceEntry sanitizeEntry(ServiceEntry entry, boolean strict)
  {
    String name = trim(entry.name());
    String description = trim(entry.description());

    if(strict)
    {
      requireMaxLength(name, MAX_NAME_LENGTH, "name");
      requireMaxLength(description, MAX_DESCRIPTION_LENGTH, "description");
    }

    return new ServiceEntry(
      name,
      description,
      strict ? requireValidServiceUri(entry.serviceUri())
        : trim(entry.serviceUri()),
      entry.enabled(),
      entry.healthCheckEnabled(),
      entry.showOnHomePage());
  }

  private String trim(String value)
  {
    return value == null ? "" : value.trim();
  }

  private void requireMaxLength(String value, int max, String what)
  {
    if(value.length() > max)
    {
      throw new IllegalArgumentException(
        "the " + what + " must not be longer than " + max + " characters");
    }
  }

  private List<String> sanitizeIdpHints(List<String> input)
  {
    if(input == null)
    {
      return List.of();
    }

    // preserve the configured order, drop blanks and duplicates
    Map<String, String> unique = new LinkedHashMap<>();
    for(String hint : input)
    {
      if(hint != null &&  ! hint.isBlank())
      {
        unique.put(hint.trim(), hint.trim());
      }
    }
    return List.copyOf(new ArrayList<>(unique.values()));
  }

  private String requireValidId(String value, String what)
  {
    String trimmed = value == null ? "" : value.trim();
    if( ! ID_PATTERN.matcher(trimmed).matches())
    {
      throw new IllegalArgumentException(
        "invalid " + what + " '" + value + "', allowed are letters, digits, "
        + "'.', '_' and '-' (1-64 characters)");
    }
    return trimmed;
  }

  /**
   * Rejects anything that is not an absolute http(s) url. This is the guard
   * that keeps the admin ui from turning the service into an open redirect for
   * arbitrary schemes.
   */
  private String requireValidServiceUri(String value)
  {
    String trimmed = value == null ? "" : value.trim();

    try
    {
      URI uri = new URI(trimmed);
      String scheme = uri.getScheme();

      if(uri.isAbsolute()
        && uri.getHost() != null
        && ("http".equalsIgnoreCase(scheme) || "https".equalsIgnoreCase(scheme)))
      {
        return trimmed;
      }
    }
    catch(Exception e)
    {
      log.debug("unparsable service uri '{}'", value, e);
    }

    throw new IllegalArgumentException(
      "invalid service uri '" + value + "', an absolute http or https url "
      + "including a host name is required");
  }

}
