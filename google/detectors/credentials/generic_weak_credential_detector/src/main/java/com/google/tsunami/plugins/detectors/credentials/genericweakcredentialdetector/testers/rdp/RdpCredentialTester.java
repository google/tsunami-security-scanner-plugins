/*
 * Copyright 2026 Google LLC
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package com.google.tsunami.plugins.detectors.credentials.genericweakcredentialdetector.testers.rdp;

import static com.google.common.base.Preconditions.checkArgument;
import static com.google.common.base.Preconditions.checkNotNull;

import com.google.common.annotations.VisibleForTesting;
import com.google.common.base.Ascii;
import com.google.common.collect.ImmutableList;
import com.google.common.collect.ImmutableSet;
import com.google.common.flogger.GoogleLogger;
import com.google.common.io.BaseEncoding;
import com.google.tsunami.common.data.NetworkServiceUtils;
import com.google.tsunami.plugins.detectors.credentials.genericweakcredentialdetector.clients.ncrack.NcrackExcludedTargetServices;
import com.google.tsunami.plugins.detectors.credentials.genericweakcredentialdetector.clients.rdp.RdpCredentialClient;
import com.google.tsunami.plugins.detectors.credentials.genericweakcredentialdetector.clients.rdp.RdpCredentialClient.AttemptResult;
import com.google.tsunami.plugins.detectors.credentials.genericweakcredentialdetector.clients.rdp.RdpCredentialClient.AuthMode;
import com.google.tsunami.plugins.detectors.credentials.genericweakcredentialdetector.clients.rdp.RdpCredentialClient.ProbeOutcome;
import com.google.tsunami.plugins.detectors.credentials.genericweakcredentialdetector.proto.CredentialType;
import com.google.tsunami.plugins.detectors.credentials.genericweakcredentialdetector.proto.TargetService;
import com.google.tsunami.plugins.detectors.credentials.genericweakcredentialdetector.provider.TestCredential;
import com.google.tsunami.plugins.detectors.credentials.genericweakcredentialdetector.tester.CredentialTester;
import com.google.tsunami.proto.NetworkEndpoint;
import com.google.tsunami.proto.NetworkService;
import com.google.tsunami.proto.TransportProtocol;
import java.security.SecureRandom;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import javax.inject.Inject;

/**
 * Pure-JDK {@link CredentialTester} for Remote Desktop Protocol (RDP) services supporting
 * NLA/CredSSP (NTLMv2) and non-NLA TLS weak or empty credentials without external binaries.
 */
public final class RdpCredentialTester extends CredentialTester {
  private static final GoogleLogger logger = GoogleLogger.forEnclosingClass();

  private static final String CANONICAL_RDP_SERVICE = "ms-wbt-server";
  private static final int MAX_CONSECUTIVE_TRANSPORT_ERRORS = 3;
  private static final int MAX_ATTEMPTS_PER_USER = 3;
  private static final int DEFAULT_MAX_UNIDENTIFIED_PROBES = 8;

  private static final ImmutableSet<String> ALLOWED_RDP_SERVICES =
      ImmutableSet.of("ms-wbt-server", "rdp", "ms-rdp", "rdp-tcp", "termsrv");
  private static final ImmutableSet<String> UNIDENTIFIED_SERVICES =
      ImmutableSet.of("", "unknown", "tcpwrapped");

  private static final SecureRandom SECURE_RANDOM = new SecureRandom();

  private final RdpCredentialClient client;
  private final ImmutableSet<TargetService> excludedTargetServices;
  private final int maxUnidentifiedProbes;
  private final AtomicInteger unidentifiedProbes = new AtomicInteger();

  @Inject
  RdpCredentialTester(
      RdpCredentialClient client,
      @NcrackExcludedTargetServices List<TargetService> excludedTargetServices) {
    this(client, excludedTargetServices, DEFAULT_MAX_UNIDENTIFIED_PROBES);
  }

  @VisibleForTesting
  public RdpCredentialTester(RdpCredentialClient client) {
    this(client, ImmutableList.of(), DEFAULT_MAX_UNIDENTIFIED_PROBES);
  }

  @VisibleForTesting
  public RdpCredentialTester(
      RdpCredentialClient client,
      List<TargetService> excludedTargetServices,
      int maxUnidentifiedProbes) {
    this.client = checkNotNull(client);
    this.excludedTargetServices = ImmutableSet.copyOf(checkNotNull(excludedTargetServices));
    checkArgument(maxUnidentifiedProbes >= 0, "maxUnidentifiedProbes must be non-negative");
    this.maxUnidentifiedProbes = maxUnidentifiedProbes;
  }

  @Override
  public String name() {
    return "RdpCredentialTester";
  }

  @Override
  public String description() {
    return "Pure-JDK RDP credential tester supporting NLA/CredSSP and non-NLA TLS weak or empty"
        + " passwords.";
  }

  @Override
  public Optional<String> targetServiceName() {
    return Optional.of(CANONICAL_RDP_SERVICE);
  }

  @Override
  public ImmutableSet<CredentialType> allowedCredentialTypes() {
    return ImmutableSet.of(CredentialType.SERVICE_DEFAULT);
  }

  @Override
  public boolean canAccept(NetworkService networkService) {
    if (excludedTargetServices.contains(TargetService.RDP)) {
      return false;
    }
    if (NetworkServiceUtils.isWebService(networkService)) {
      return false;
    }
    TransportProtocol transport = networkService.getTransportProtocol();
    if (transport != TransportProtocol.TRANSPORT_PROTOCOL_UNSPECIFIED
        && transport != TransportProtocol.TCP) {
      return false;
    }
    NetworkEndpoint endpoint = networkService.getNetworkEndpoint();
    int port = endpoint.getPort().getPortNumber();
    if (port <= 0 || port > 65535) {
      return false;
    }
    if (resolveHost(endpoint).isEmpty()) {
      return false;
    }

    String serviceName = normalizeServiceName(networkService);
    if (ALLOWED_RDP_SERVICES.contains(serviceName)) {
      return true;
    }
    return UNIDENTIFIED_SERVICES.contains(serviceName)
        && unidentifiedProbes.get() < maxUnidentifiedProbes;
  }

  @Override
  public boolean batched() {
    return false;
  }

  @Override
  public ImmutableList<TestCredential> testValidCredentials(
      NetworkService networkService, List<TestCredential> credentials) {
    if (!canAccept(networkService) || credentials.isEmpty()) {
      return ImmutableList.of();
    }
    if (UNIDENTIFIED_SERVICES.contains(normalizeServiceName(networkService))) {
      unidentifiedProbes.incrementAndGet();
    }

    NetworkEndpoint endpoint = networkService.getNetworkEndpoint();
    String host = resolveHost(endpoint).orElseThrow();
    int port = endpoint.getPort().getPortNumber();

    String canaryUser = "tsunami-probe-" + randomHex(8);
    String canaryPassword = "tsunami-pw-" + randomHex(12);
    ProbeOutcome probe = client.probe(host, port, canaryUser, canaryPassword);
    if (!probe.isVerifiable()) {
      logger.atFine().log( // NOMUTANTS -- diagnostic logging
          "Skipping RDP credential testing (probe status=%s).", probe.status());
      return ImmutableList.of();
    }

    AuthMode mode = probe.mode();
    Set<String> skippedUsers = new HashSet<>();
    Map<String, Integer> attemptsPerUser = new HashMap<>();
    int consecutiveTransportErrors = 0;

    for (TestCredential credential : credentials) {
      String username = credential.username();
      String password = credential.password().orElse("");

      if (mode != AuthMode.NO_AUTH && username.isEmpty()) {
        continue;
      }
      String userKey = Ascii.toLowerCase(username);
      if (skippedUsers.contains(userKey)) {
        continue;
      }
      if (mode != AuthMode.NO_AUTH
          && attemptsPerUser.getOrDefault(userKey, 0) >= MAX_ATTEMPTS_PER_USER) {
        continue;
      }

      AttemptResult result =
          client.authenticate(host, probe.resolvedAddress(), port, mode, username, password);
      switch (result) {
        case SUCCESS -> {
          return ImmutableList.of(credential);
        }
        case AUTH_FAILED -> {
          consecutiveTransportErrors = 0;
          attemptsPerUser.put(userKey, attemptsPerUser.getOrDefault(userKey, 0) + 1);
        }
        case ACCOUNT_UNAVAILABLE -> {
          consecutiveTransportErrors = 0;
          skippedUsers.add(userKey);
        }
        case AUTH_UNSUPPORTED -> {
          return ImmutableList.of();
        }
        case NOT_RDP_SERVICE -> {
          consecutiveTransportErrors++;
          if (consecutiveTransportErrors >= MAX_CONSECUTIVE_TRANSPORT_ERRORS) {
            logger.atFine().log( // NOMUTANTS -- diagnostic logging
                "Stopping RDP credential testing after %d consecutive transport errors.",
                consecutiveTransportErrors);
            return ImmutableList.of();
          }
        }
      }
    }

    return ImmutableList.of();
  }

  private static String normalizeServiceName(NetworkService networkService) {
    String raw = NetworkServiceUtils.getServiceName(networkService);
    return raw.startsWith("ssl/") ? raw.substring(4) : raw;
  }

  private static String randomHex(int numBytes) {
    byte[] bytes = new byte[numBytes];
    SECURE_RANDOM.nextBytes(bytes);
    return BaseEncoding.base16().lowerCase().encode(bytes);
  }

  private static Optional<String> resolveHost(NetworkEndpoint endpoint) {
    String ip = endpoint.getIpAddress().getAddress();
    if (!ip.isEmpty()) {
      return Optional.of(ip);
    }
    String hostname = endpoint.getHostname().getName();
    if (!hostname.isEmpty()) {
      return Optional.of(hostname);
    }
    return Optional.empty();
  }
}
