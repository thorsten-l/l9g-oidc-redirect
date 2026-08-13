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

import jakarta.annotation.PostConstruct;
import jakarta.annotation.PreDestroy;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicInteger;
import l9g.oidc.redirect.LogMessage;
import l9g.oidc.redirect.dto.HealthStatus;
import l9g.oidc.redirect.dto.RedirectServicesData.ServiceEntry;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestClient;

/**
 * Probes every service flagged with {@code healthCheckEnabled} on a fixed
 * schedule and keeps the outcome in memory.
 *
 * <p>
 * The results are deliberately <b>not</b> persisted: they describe the current
 * moment, and a status restored from disk after a restart would be a lie.</p>
 *
 * <p>
 * The interval comes from {@code app.health-check.interval}. It is a fixed
 * <i>delay</i>, so the pause is measured after a run finishes; a slow round
 * therefore delays the next one instead of piling up.</p>
 *
 * @author Thorsten Ludewig (t.ludewig@gmail.com)
 */
@Service
@Slf4j
@RequiredArgsConstructor
public class HealthCheckService
{
  private final RedirectServicesStore redirectServicesStore;

  private final Map<String, HealthStatus> statusById = new ConcurrentHashMap<>();

  /**
   * Bounds a single probe, applied to both connect and read. Without it one
   * hanging target would stall the whole round, because the checks run
   * sequentially on the scheduler thread.
   */
  @Value("${app.health-check.timeout}")
  private Duration probeTimeout;

  /**
   * Only read for the startup log line, the schedule itself is driven by the
   * annotation below.
   */
  @Value("${app.health-check.interval}")
  private Duration interval;

  /**
   * Upper bound of concurrently probed services. A full round takes at most
   * ceil(services / threads) * timeout, which has to stay below the interval.
   */
  @Value("${app.health-check.threads}")
  private int probeThreads;

  private RestClient restClient;

  private ExecutorService executor;

  @PostConstruct
  private void initialize()
  {
    SimpleClientHttpRequestFactory factory = new SimpleClientHttpRequestFactory();
    factory.setConnectTimeout(probeTimeout);
    factory.setReadTimeout(probeTimeout);
    restClient = RestClient.builder().requestFactory(factory).build();

    if(probeThreads < 1)
    {
      throw new IllegalStateException(
        "app.health-check.threads must be at least 1, but is " + probeThreads);
    }

    AtomicInteger counter = new AtomicInteger();
    executor = Executors.newFixedThreadPool(probeThreads, runnable ->
    {
      Thread thread = new Thread(
        runnable, "health-check-" + counter.incrementAndGet());
      thread.setDaemon(true);
      return thread;
    });

    log.info(LogMessage.build("initialize")
      .put("event", "health-check-configured")
      .put("interval", interval.toString())
      .put("timeout", probeTimeout.toString())
      .put("threads", probeThreads)
      .toJsonString());
  }

  @PreDestroy
  private void shutdown()
  {
    // a probe in flight carries no state worth finishing
    executor.shutdownNow();
  }

  /**
   * @return an immutable snapshot, keyed by service id
   */
  public Map<String, HealthStatus> getStatusById()
  {
    return Map.copyOf(statusById);
  }

  @Scheduled(fixedDelayString = "${app.health-check.interval}")
  public void checkAll()
  {
    long startedAt = System.nanoTime();

    Map<String, ServiceEntry> services =
      redirectServicesStore.getData().services();

    List<Callable<Void>> probes = new ArrayList<>();
    Set<String> checked = new HashSet<>();

    services.forEach((serviceId, entry) ->
    {
      if(entry.healthCheckEnabled())
      {
        checked.add(serviceId);
        probes.add(() ->
        {
          check(serviceId, entry);
          return null;
        });
      }
    });

    if( ! probes.isEmpty())
    {
      runInParallel(probes);
    }

    // forget services that were deleted or had the flag switched off
    statusById.keySet().retainAll(checked);

    log.debug("checked {} service(s) in {} ms",
      probes.size(), (System.nanoTime() - startedAt) / 1_000_000);
  }

  /**
   * Runs every probe on its own pool thread and waits for the whole round.
   * Each single probe is already bounded by the configured timeout, so the
   * round cannot hang indefinitely.
   */
  private void runInParallel(List<Callable<Void>> probes)
  {
    try
    {
      for(Future<Void> future : executor.invokeAll(probes))
      {
        try
        {
          // the probes swallow their own errors, this is a safety net so that
          // an unexpected one cannot disappear silently
          future.get();
        }
        catch(ExecutionException e)
        {
          log.error(LogMessage.build("runInParallel")
            .put("event", "probe-failed-unexpectedly")
            .put("exception", String.valueOf(e.getCause()))
            .toJsonString(), e.getCause());
        }
      }
    }
    catch(InterruptedException e)
    {
      Thread.currentThread().interrupt();
      log.warn(LogMessage.build("runInParallel")
        .put("event", "health-check-round-interrupted")
        .put("probeCount", probes.size())
        .toJsonString());
    }
  }

  private void check(String serviceId, ServiceEntry entry)
  {
    boolean healthy = probe(serviceId, entry.serviceUri());
    HealthStatus previous = statusById.get(serviceId);

    // lastSeen survives a failure, it is the last successful contact
    Instant lastSeen = healthy
      ? Instant.now() : (previous == null ? null : previous.lastSeen());

    statusById.put(serviceId, new HealthStatus(healthy, lastSeen));

    // only transitions are worth an info line, a check every couple of minutes
    // would otherwise flood graylog with unchanged state
    if(previous == null || previous.healthy() != healthy)
    {
      LogMessage message = LogMessage.build("check")
        .put("event", healthy ? "service-healthy" : "service-unhealthy")
        .put("serviceId", serviceId)
        .put("serviceUri", entry.serviceUri())
        .put("previouslyKnown", previous != null);

      if(healthy)
      {
        log.info(message.toJsonString());
      }
      else
      {
        log.warn(message.toJsonString());
      }
    }
  }

  private boolean probe(String serviceId, String serviceUri)
  {
    try
    {
      HttpStatusCode status = restClient
        .get()
        .uri(serviceUri)
        .exchange((request, response) -> response.getStatusCode());

      boolean healthy = status.is2xxSuccessful() || status.is3xxRedirection();

      log.debug("probe {} -> {} (healthy={})", serviceUri, status, healthy);
      return healthy;
    }
    catch(Exception e)
    {
      // unreachable, tls failure, timeout - all the same to a health check
      log.debug("probe {} of {} failed", serviceUri, serviceId, e);
      return false;
    }
  }

}
