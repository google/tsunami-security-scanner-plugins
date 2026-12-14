/*
 * Copyright 2023 Google LLC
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
package com.google.tsunami.plugins.detectors.credentials.genericweakcredentialdetector;

import static com.google.common.base.Preconditions.checkNotNull;
import static com.google.common.collect.ImmutableSet.toImmutableSet;

import com.google.common.annotations.VisibleForTesting;
import com.google.common.base.Ascii;
import com.google.common.base.Stopwatch;
import com.google.common.collect.ImmutableList;
import com.google.common.collect.ImmutableMap;
import com.google.common.collect.ImmutableSet;
import com.google.common.collect.MultimapBuilder;
import com.google.common.collect.Multimaps;
import com.google.common.collect.SetMultimap;
import com.google.common.flogger.GoogleLogger;
import com.google.protobuf.util.Timestamps;
import com.google.tsunami.common.data.NetworkServiceUtils;
import com.google.tsunami.common.net.http.HttpClient;
import com.google.tsunami.common.time.UtcClock;
import com.google.tsunami.plugin.PluginType;
import com.google.tsunami.plugin.VulnDetector;
import com.google.tsunami.plugin.annotations.PluginInfo;
import com.google.tsunami.plugins.detectors.credentials.genericweakcredentialdetector.composer.WeakCredentialComposer;
import com.google.tsunami.plugins.detectors.credentials.genericweakcredentialdetector.proto.CredentialType;
import com.google.tsunami.plugins.detectors.credentials.genericweakcredentialdetector.provider.CredentialProvider;
import com.google.tsunami.plugins.detectors.credentials.genericweakcredentialdetector.provider.TestCredential;
import com.google.tsunami.plugins.detectors.credentials.genericweakcredentialdetector.tester.CredentialTester;
import com.google.tsunami.plugins.detectors.credentials.genericweakcredentialdetector.testers.hydra.HydraCredentialTester;
import com.google.tsunami.plugins.detectors.credentials.genericweakcredentialdetector.testers.ncrack.NcrackCredentialTester;
import com.google.tsunami.plugins.detectors.credentials.genericweakcredentialdetector.testers.rdp.RdpCredentialTester;
import com.google.tsunami.proto.AdditionalDetail;
import com.google.tsunami.proto.Credential;
import com.google.tsunami.proto.Credentials;
import com.google.tsunami.proto.DetectionReport;
import com.google.tsunami.proto.DetectionReportList;
import com.google.tsunami.proto.DetectionStatus;
import com.google.tsunami.proto.NetworkService;
import com.google.tsunami.proto.Severity;
import com.google.tsunami.proto.TargetInfo;
import com.google.tsunami.proto.Vulnerability;
import com.google.tsunami.proto.VulnerabilityId;
import java.time.Clock;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import javax.inject.Inject;

/**
 * The weak credentials plugins checks credentials on all the services supported by testers like
 * {@link NcrackCredentialTester}. See the {@link CredentialProvider}s registered in {@link
 * GenericWeakCredentialDetectorBootstrapModule} for the list of passwords checked by the detector.
 * Add additional {@link CredentialProvider} to test more credentials.
 */
@PluginInfo(
    type = PluginType.VULN_DETECTION,
    name = "GenericCredentialDetectorPlugin",
    version = "0.1",
    description = "Checks for weak credentials using tools like ncrack (https://nmap.org/ncrack/).",
    author = "Tsunami Team (tsunami-dev@google.com)",
    bootstrapModule = GenericWeakCredentialDetectorBootstrapModule.class)
public final class GenericWeakCredentialDetector implements VulnDetector {
  private static final GoogleLogger logger = GoogleLogger.forEnclosingClass();
  private static final Severity DEFAULT_SEVERITY = Severity.CRITICAL;

  @VisibleForTesting final ImmutableSet<CredentialProvider> providers;
  @VisibleForTesting final ImmutableSet<CredentialTester> testers;
  private final Clock utcClock;

  private static final ImmutableMap<String, String> FINDING_SERVICE_OVERRIDE =
      ImmutableMap.of("ms-wbt-server", "rdp");

  @Inject
  GenericWeakCredentialDetector(
      Set<CredentialProvider> providers,
      Set<CredentialTester> testers,
      @UtcClock Clock utcClock,
      HttpClient httpClient) {
    this(
        ImmutableSet.copyOf(checkNotNull(providers)),
        ImmutableSet.copyOf(checkNotNull(testers)),
        utcClock,
        httpClient);
  }

  @VisibleForTesting
  GenericWeakCredentialDetector(
      ImmutableSet<CredentialProvider> providers,
      ImmutableSet<CredentialTester> testers,
      Clock utcClock,
      HttpClient httpClient) {
    this.providers = checkNotNull(providers);
    this.testers = checkNotNull(testers);
    this.utcClock = checkNotNull(utcClock);
  }

  @Override
  public DetectionReportList detect(
      TargetInfo targetInfo, ImmutableList<NetworkService> matchedServices) {
    logger.atInfo().log("Starting weak credential detection.");
    Stopwatch stopwatch = Stopwatch.createStarted();
    DetectionReportList.Builder detectionReportsBuilder = DetectionReportList.newBuilder();

    matchedServices.stream()
        .filter(
            networkService -> testers.stream().anyMatch(tester -> tester.canAccept(networkService)))
        .forEach(
            networkService ->
                testServiceAndAddDetectionReport(
                    targetInfo, networkService, detectionReportsBuilder));
    logger.atInfo().log("Weak credential detection finished in %s.", stopwatch.stop());
    return detectionReportsBuilder.build();
  }

  @Override
  public ImmutableList<Vulnerability> getAdvisories() {
    // Currently, we do not return any advisories for weak credentials. The notion of an advisory
    // is very close to one having an identifier (e.g. CVE, GHSA, RSA, ...) and does not necessarily
    // makes sense for weak credentials.
    return ImmutableList.of();
  }

  private void testServiceAndAddDetectionReport(
      TargetInfo targetInfo,
      NetworkService networkService,
      DetectionReportList.Builder detectionReportsBuilder) {
    boolean rdpTesterAccepted =
        testers.stream()
            .anyMatch(tester ->
                tester instanceof RdpCredentialTester && tester.canAccept(networkService));
    SetMultimap<String, TestCredential> credentialsByServiceName =
        MultimapBuilder.linkedHashKeys().linkedHashSetValues().build();
    for (CredentialTester tester : testers) {
      if (rdpTesterAccepted && tester instanceof HydraCredentialTester) {
        continue;
      }
      if (!tester.canAccept(networkService)) {
        continue;
      }
      ImmutableList<TestCredential> discovered = runTesterAndAddFinding(networkService, tester);
      if (!discovered.isEmpty()) {
        String effectiveServiceName = resolveFindingServiceName(networkService, tester);
        credentialsByServiceName.putAll(effectiveServiceName, discovered);
      }
    }

    Multimaps.asMap(credentialsByServiceName)
        .forEach((serviceName, credentials) ->
            addFindingForCredential(
                targetInfo,
                networkService,
                serviceName,
                ImmutableList.copyOf(credentials),
                detectionReportsBuilder));
  }

  private ImmutableList<TestCredential> runTesterAndAddFinding(
      NetworkService networkService, CredentialTester tester) {
    // Multiple providers could give the same credentials, so create
    // a set to dedupe them before testing.
    HashSet<TestCredential> credentials = new LinkedHashSet<>();

    Optional<String> testerTargetService = getTesterTargetService(tester);
    NetworkService providerLookupService =
        testerTargetService
            .map(overrideName ->
                networkService.toBuilder()
                    .setServiceName(overrideName)
                    .clearSoftware()
                    .clearServiceContext()
                    .build())
            .orElse(networkService);

    ImmutableSet<CredentialType> allowedTypes = tester.allowedCredentialTypes();
    ImmutableSet<CredentialProvider> effectiveProvider =
        allowedTypes.isEmpty()
            ? providers
            : providers.stream()
                .filter(provider -> allowedTypes.contains(provider.type()))
                .collect(toImmutableSet());

    // Sort all providers according to their priorities
    ImmutableList<CredentialProvider> prioritizedCredProviders =
        ImmutableList.sortedCopyOf(CredentialProvider.comparator(), effectiveProvider);
    for (CredentialProvider provider : prioritizedCredProviders) {
      provider.generateTestCredentials(providerLookupService).forEachRemaining(credentials::add);
    }

    return new WeakCredentialComposer(ImmutableList.copyOf(credentials), tester)
        .run(networkService);
  }

  private static Optional<String> getTesterTargetService(CredentialTester tester) {
    Optional<String> override = tester.targetServiceName();
    if (override.isEmpty()) {
      return Optional.empty();
    }
    return Optional.of(Ascii.toLowerCase(override.get()));
  }

  private static String resolveFindingServiceName(
      NetworkService networkService, CredentialTester tester) {
    Optional<String> override = getTesterTargetService(tester);
    if (override.isPresent()) {
      String overridden = override.get();
      return FINDING_SERVICE_OVERRIDE.getOrDefault(overridden, overridden);
    }
    return getServiceName(networkService);
  }

  private void addFindingForCredential(
      TargetInfo targetInfo,
      NetworkService networkService,
      String effectiveServiceName,
      ImmutableList<TestCredential> testCredentials,
      DetectionReportList.Builder detectionReportsBuilder) {
    detectionReportsBuilder.addDetectionReports(
        DetectionReport.newBuilder()
            .setTargetInfo(targetInfo)
            .setNetworkService(networkService)
            .setDetectionTimestamp(Timestamps.fromMillis(utcClock.instant().toEpochMilli()))
            .setDetectionStatus(DetectionStatus.VULNERABILITY_VERIFIED)
            .setVulnerability(
                Vulnerability.newBuilder()
                    .setMainId(
                        VulnerabilityId.newBuilder()
                            .setPublisher("GOOGLE")
                            .setValue(buildVulnerabilityId(effectiveServiceName)))
                    .setSeverity(DEFAULT_SEVERITY)
                    .setTitle(buildTitle(effectiveServiceName))
                    .setCvssV3("7.5") // CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N
                    .setDescription(buildDescription(networkService, effectiveServiceName))
                    .setRecommendation("Change the password of all affected users to a strong one.")
                    .addAdditionalDetails(buildCredentialDetail(testCredentials)))
            .build());
  }

  private static String buildVulnerabilityId(String effectiveServiceName) {
    var name = "WEAK_CREDENTIALS_FOR_" + Ascii.toUpperCase(effectiveServiceName);
    return name.replace(' ', '_');
  }

  private static String getServiceName(NetworkService networkService) {
    String serviceName = NetworkServiceUtils.getServiceName(networkService);
    if (FINDING_SERVICE_OVERRIDE.containsKey(serviceName)) {
      return FINDING_SERVICE_OVERRIDE.get(serviceName);
    }

    String webServiceName = NetworkServiceUtils.getWebServiceName(networkService);
    return webServiceName.isEmpty() ? serviceName : webServiceName;
  }

  private static String buildTitle(String effectiveServiceName) {
    return String.format("Weak '%s' service credential", effectiveServiceName);
  }

  private static String buildDescription(
      NetworkService networkService, String effectiveServiceName) {
    String affectedPort =
        networkService.getNetworkEndpoint().hasPort()
            ? String.valueOf(networkService.getNetworkEndpoint().getPort().getPortNumber())
            : "unknown";
    return String.format(
        "Well known or weak credentials are detected for '%s' service on port '%s'.",
        effectiveServiceName, affectedPort);
  }

  private static AdditionalDetail buildCredentialDetail(
      ImmutableList<TestCredential> testCredentials) {
    List<Credential> credentials = new ArrayList<>();
    for (TestCredential cred : testCredentials) {
      Credential.Builder credentialBuilder = Credential.newBuilder().setUsername(cred.username());
      cred.password().ifPresent(credentialBuilder::setPassword);
      credentials.add(credentialBuilder.build());
    }
    return AdditionalDetail.newBuilder()
        .setDescription("Identified credential(s)")
        .setCredentials(Credentials.newBuilder().addAllCredential(credentials))
        .build();
  }
}
