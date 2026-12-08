/*
 * Copyright 2020 Google LLC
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
package com.google.tsunami.plugins.fingerprinters.web;

import static com.google.common.base.Preconditions.checkNotNull;
import static com.google.common.collect.ImmutableList.toImmutableList;
import static com.google.common.collect.ImmutableSet.toImmutableSet;
import static com.google.tsunami.common.net.http.HttpRequest.get;
import static com.google.tsunami.common.net.http.HttpRequest.post;
import static com.google.tsunami.common.net.http.HttpStatus.TEMPORARY_REDIRECT;
import static java.util.stream.Collectors.joining;

import com.google.common.collect.ImmutableMap;
import com.google.common.collect.ImmutableSet;
import com.google.common.flogger.GoogleLogger;
import com.google.protobuf.ByteString;
import com.google.tsunami.common.data.NetworkEndpointUtils;
import com.google.tsunami.common.data.NetworkServiceUtils;
import com.google.tsunami.common.net.http.HttpClient;
import com.google.tsunami.common.net.http.HttpHeaders;
import com.google.tsunami.common.net.http.HttpResponse;
import com.google.tsunami.common.net.http.HttpStatus;
import com.google.tsunami.plugin.PluginType;
import com.google.tsunami.plugin.ServiceFingerprinter;
import com.google.tsunami.plugin.annotations.ForWebService;
import com.google.tsunami.plugin.annotations.PluginInfo;
import com.google.tsunami.plugins.fingerprinters.web.crawl.Crawler;
import com.google.tsunami.plugins.fingerprinters.web.crawl.ScopeUtils;
import com.google.tsunami.plugins.fingerprinters.web.data.FingerprintData;
import com.google.tsunami.plugins.fingerprinters.web.data.FingerprintRegistry;
import com.google.tsunami.plugins.fingerprinters.web.detection.SoftwareDetector;
import com.google.tsunami.plugins.fingerprinters.web.detection.SoftwareDetector.DetectedSoftware;
import com.google.tsunami.plugins.fingerprinters.web.detection.VersionDetector;
import com.google.tsunami.plugins.fingerprinters.web.detection.VersionDetector.DetectedVersion;
import com.google.tsunami.plugins.fingerprinters.web.proto.SoftwareIdentity;
import com.google.tsunami.proto.CrawlConfig;
import com.google.tsunami.proto.CrawlResult;
import com.google.tsunami.proto.FingerprintingReport;
import com.google.tsunami.proto.NetworkService;
import com.google.tsunami.proto.ServiceContext;
import com.google.tsunami.proto.Software;
import com.google.tsunami.proto.TargetInfo;
import com.google.tsunami.proto.Version;
import com.google.tsunami.proto.Version.VersionType;
import com.google.tsunami.proto.VersionSet;
import com.google.tsunami.proto.WebServiceContext;
import java.io.IOException;
import java.net.URI;
import java.util.Collection;
import java.util.HashSet;
import java.util.Optional;
import java.util.Set;
import javax.inject.Inject;

/** A {@link ServiceFingerprinter} plugin that fingerprints web applications. */
@PluginInfo(
    type = PluginType.SERVICE_FINGERPRINT,
    name = "WebServiceFingerprinter",
    version = "0.1",
    description = "Identifies web application and versions.",
    author = "Tsunami Team (tsunami-dev@google.com)",
    bootstrapModule = WebServiceFingerprinterBootstrapModule.class)
@ForWebService
public final class WebServiceFingerprinter implements ServiceFingerprinter {

  private static final GoogleLogger logger = GoogleLogger.forEnclosingClass();

  private final FingerprintRegistry fingerprintRegistry;
  private final Crawler crawler;
  private final SoftwareDetector softwareDetector;
  private final VersionDetector.Factory versionDetectorFactory;
  private final WebServiceFingerprinterConfigs configs;
  private final HttpClient httpClient;

  @Inject
  WebServiceFingerprinter(
      FingerprintRegistry fingerprintRegistry,
      Crawler crawler,
      SoftwareDetector softwareDetector,
      VersionDetector.Factory versionDetectorFactory,
      WebServiceFingerprinterConfigs configs,
      HttpClient httpClient) {
    this.fingerprintRegistry = checkNotNull(fingerprintRegistry);
    this.crawler = checkNotNull(crawler);
    this.softwareDetector = checkNotNull(softwareDetector);
    this.versionDetectorFactory = checkNotNull(versionDetectorFactory);
    this.configs = checkNotNull(configs);
    this.httpClient = checkNotNull(httpClient);
  }

  @Override
  public FingerprintingReport fingerprint(TargetInfo targetInfo, NetworkService networkService) {
    String startingUrl = NetworkServiceUtils.buildWebApplicationRootUrl(networkService);
    logger.atInfo().log("WebServiceFingerprinter start fingerprinting '%s'.", startingUrl);

    ImmutableSet<CrawlResult> crawlResults =
        crawlNetworkService(startingUrl, networkService, configs.shouldEnforceCrawlingScopeCheck());
    logger.atInfo().log(
        "WebServiceFingerprinter discovered %d different files on '%s'.",
        crawlResults.size(), NetworkServiceUtils.buildWebApplicationRootUrl(networkService));

    ImmutableSet<DetectedSoftware> detectedSoftware = softwareDetector.detectSoftware(crawlResults);
    logger.atInfo().log(
        "WebServiceFingerprinter discovered %d potential applications for '%s': [%s].",
        detectedSoftware.size(),
        startingUrl,
        detectedSoftware.stream()
            .map(software -> software.softwareIdentity().getSoftware())
            .collect(joining(",")));

    ImmutableMap<DetectedSoftware, DetectedVersion> versionsBySoftware =
        detectSoftwareVersions(detectedSoftware, networkService);

    ImmutableSet<CrawlResult> crawlResultsForRecording =
        crawlResults.stream()
            .filter(
                crawlResult ->
                    !configs.getContentTypeExclusions().contains(crawlResult.getContentType()))
            .map(this::sanitizeCrawlResultForRecording)
            .collect(toImmutableSet());

    if (versionsBySoftware.isEmpty()) {
      logger.atInfo().log(
          "WebServiceFingerprinter failed to confirm running web application on '%s' using existing"
              + " hashes. Try custom heuristics instead",
          startingUrl);
      return fingerprintWithCustomHeuristics(networkService, startingUrl, crawlResultsForRecording);
    } else {
      logger.atInfo().log(
          "WebServiceFingerprinter identified %d results for '%s'.",
          versionsBySoftware.size(), startingUrl);
      return FingerprintingReport.newBuilder()
          .addAllNetworkServices(
              versionsBySoftware.entrySet().stream()
                  .map(entry ->
                      addWebServiceContext(
                          networkService,
                          Optional.of(entry.getKey()),
                          Optional.of(entry.getValue()),
                          crawlResultsForRecording))
                  .collect(toImmutableList()))
          .build();
    }
  }

  private CrawlResult sanitizeCrawlResultForRecording(CrawlResult crawlResult) {
    if (crawlResult.getContent().size() >= configs.getMaxRecordingContentSize()) {
      return crawlResult.toBuilder().clearContent().clearCrawlContentType().build();
    }
    return crawlResult;
  }

  private FingerprintingReport fingerprintWithCustomHeuristics(
      NetworkService networkService, String startingUrl, ImmutableSet<CrawlResult> crawlResults) {
    ImmutableSet<DetectedSoftware> detectedSoftware =
        detectSoftwareByCustomHeuristics(networkService, startingUrl);

    if (detectedSoftware.isEmpty()) {
      logger.atInfo().log(
          "WebServiceFingerprinter failed to confirm running web application on '%s' using custom"
              + " heuristics either.",
          startingUrl);
      return FingerprintingReport.newBuilder()
          .addNetworkServices(
              addWebServiceContext(
                  networkService, Optional.empty(), Optional.empty(), crawlResults))
          .build();
    }

    logger.atInfo().log(
        "WebServiceFingerprinter discovered %d potential applications for '%s': [%s] using custom"
            + " heuristics.",
        detectedSoftware.size(),
        startingUrl,
        detectedSoftware.stream()
            .map(software -> software.softwareIdentity().getSoftware())
            .collect(joining(",")));
    return FingerprintingReport.newBuilder()
        .addAllNetworkServices(
            detectedSoftware.stream()
                .map(
                    software ->
                        addWebServiceContext(
                            networkService,
                            Optional.of(
                                DetectedSoftware.builder()
                                    .setSoftwareIdentity(software.softwareIdentity())
                                    .setRootPath(getApplicationRootPath(startingUrl))
                                    .setContentHashes(software.contentHashes())
                                    .build()),
                            Optional.empty(),
                            crawlResults))
                .collect(toImmutableList()))
        .build();
  }

  private static String getApplicationRootPath(String startingUrl) {
    try {
      String path = URI.create(startingUrl).getPath();
      return (path == null || path.isEmpty()) ? "/" : path;
    } catch (IllegalArgumentException e) {
      return "/";
    }
  }

  private ImmutableMap<DetectedSoftware, DetectedVersion> detectSoftwareVersions(
      Collection<DetectedSoftware> detectedSoftware, NetworkService networkService) {
    ImmutableMap.Builder<DetectedSoftware, DetectedVersion> versionsBySoftwareBuilder =
        ImmutableMap.builder();
    for (DetectedSoftware software : detectedSoftware) {
      Optional<FingerprintData> fingerprintData =
          fingerprintRegistry.getFingerprintData(software.softwareIdentity());
      if (!fingerprintData.isPresent()) {
        logger.atSevere().log(
            "No fingerprint data for '%s'.", software.softwareIdentity().getSoftware());
        continue;
      }

      VersionDetector versionDetector =
          versionDetectorFactory.create(
              networkService,
              fingerprintData.get(),
              software,
              configs.getMaxFailedSiftingRequests(),
              configs.getMaxAllowedSiftingRequest());
      versionsBySoftwareBuilder.put(software, versionDetector.detectVersions());
    }
    return versionsBySoftwareBuilder.build();
  }

  private static NetworkService addWebServiceContext(
      NetworkService networkService,
      Optional<DetectedSoftware> detectedSoftware,
      Optional<DetectedVersion> detectedVersion,
      ImmutableSet<CrawlResult> crawlResults) {
    WebServiceContext.Builder webServiceContextBuilder =
        WebServiceContext.newBuilder().addAllCrawlResults(crawlResults);
    detectedSoftware.ifPresent(
        software ->
            webServiceContextBuilder
                .setApplicationRoot(software.rootPath())
                .setSoftware(
                    Software.newBuilder().setName(software.softwareIdentity().getSoftware())));
    detectedVersion.ifPresent(
        version ->
            webServiceContextBuilder.setVersionSet(
                VersionSet.newBuilder()
                    .addAllVersions(
                        version.versions().stream()
                            .map(
                                v ->
                                    Version.newBuilder()
                                        .setType(VersionType.NORMAL)
                                        .setFullVersionString(v.getFullName())
                                        .build())
                            .collect(toImmutableList()))
                    .build()));
    return networkService.toBuilder()
        .setServiceContext(
            ServiceContext.newBuilder().setWebServiceContext(webServiceContextBuilder.build()))
        .build();
  }

  private ImmutableSet<CrawlResult> crawlNetworkService(
      String seedingUrl, NetworkService networkService, boolean shouldEnforceScopeCheck) {
    CrawlConfig crawlConfig =
        CrawlConfig.newBuilder()
            .addScopes(ScopeUtils.fromUrl(seedingUrl))
            .setShouldEnforceScopeCheck(shouldEnforceScopeCheck)
            .addSeedingUrls(seedingUrl)
            // TODO: b/293337245 This is a Temporary change to include jenkins login url in seeding
            // urls. This will be replaced by making seeding url configurable through cli options
            // instead.
            .addSeedingUrls(seedingUrl + "/login?from=%2F")
            .setMaxDepth(3)
            .setNetworkEndpoint(networkService.getNetworkEndpoint())
            .build();
    return crawler.crawl(crawlConfig);
  }

  private ImmutableSet<DetectedSoftware> detectSoftwareByCustomHeuristics(
      NetworkService networkService, String startingUrl) {
    HashSet<DetectedSoftware> detectedSoftware = new HashSet<>();

    checkForMlflow(detectedSoftware, networkService, startingUrl);
    checkForZenMl(detectedSoftware, networkService, startingUrl);
    checkForArgoCd(detectedSoftware, networkService, startingUrl);
    checkForKubeflow(detectedSoftware, networkService, startingUrl);
    checkForAirbyte(detectedSoftware, networkService, startingUrl);
    checkForMcpServer(detectedSoftware, networkService, startingUrl);
    return ImmutableSet.copyOf(detectedSoftware);
  }

  private void checkForMlflow(
      Set<DetectedSoftware> software, NetworkService networkService, String startingUrl) {
    logger.atInfo().log("probing Mlflow ping - custom fingerprint phase");

    // We want to test weak credentials against mlflow versions above 2.5 which has basic
    // authentication module.these versions return a 401 status code and a link to documentation
    // about how to authenticate.
    var pingApiUrl = NetworkServiceUtils.buildWebApplicationRootUrl(networkService) + "ping";
    try {
      HttpResponse apiPingResponse = httpClient.send(get(pingApiUrl).withEmptyHeaders().build());

      if (apiPingResponse.status() != HttpStatus.UNAUTHORIZED
          || apiPingResponse.bodyString().isEmpty()) {
        return;
      }

      if (apiPingResponse
          .bodyString()
          .get()
          .contains(
              "You are not authenticated. Please see "
                  + "https://www.mlflow.org/docs/latest/auth/index.html"
                  + "#authenticating-to-mlflow "
                  + "on how to authenticate")) {
        software.add(
            DetectedSoftware.builder()
                .setSoftwareIdentity(SoftwareIdentity.newBuilder().setSoftware("mlflow").build())
                .setRootPath(startingUrl)
                .setContentHashes(ImmutableMap.of())
                .build());
      }
    } catch (IOException e) {
      logger.atWarning().withCause(e).log("Unable to query '%s'.", pingApiUrl);
    }
  }

  private void checkForZenMl(
      Set<DetectedSoftware> software, NetworkService networkService, String startingUrl) {
    logger.atInfo().log("probing ZenMl login page and login api - custom fingerprint phase");

    // we double-check both the api and login page
    var loginApiUrl =
        NetworkServiceUtils.buildWebApplicationRootUrl(networkService) + "api/v1/login";
    try {
      // test login api with a random username and password and for sure not exist
      HttpResponse apiLoginResponse =
          httpClient.send(
              post(loginApiUrl)
                  .setHeaders(
                      HttpHeaders.builder()
                          .addHeader("Content-Type", "application/x-www-form-urlencoded")
                          .build())
                  .setRequestBody(
                      ByteString.copyFromUtf8(
                          "username=aHkPdMlQoWjRtBnX&password=aHkPdMlQoWjRtBnX"))
                  .build());

      if (!(apiLoginResponse.status() == HttpStatus.UNAUTHORIZED
          && apiLoginResponse.bodyString().isPresent()
          && apiLoginResponse
              .bodyString()
              .get()
              .equals(
                  "{\"detail\":[\"AuthorizationException\","
                      + "\"Authentication error: invalid username or password\"]}"))) {
        return;
      }
    } catch (IOException e) {
      logger.atWarning().withCause(e).log("Unable to query '%s'.", loginApiUrl);
      return;
    }

    var loginUrl = NetworkServiceUtils.buildWebApplicationRootUrl(networkService) + "login";
    try {
      HttpResponse loginPageResponse = httpClient.send(get(loginUrl).withEmptyHeaders().build());
      if (!(loginPageResponse.bodyString().isPresent()
          && loginPageResponse.bodyString().get().contains("<title>ZenML Dashboard</title>"))) {
        return;
      }
      software.add(
          DetectedSoftware.builder()
              .setSoftwareIdentity(SoftwareIdentity.newBuilder().setSoftware("zenml").build())
              .setRootPath(startingUrl)
              .setContentHashes(ImmutableMap.of())
              .build());
    } catch (IOException e) {
      logger.atWarning().withCause(e).log("Unable to query '%s'.", loginUrl);
    }
  }

  private void checkForArgoCd(
      Set<DetectedSoftware> software, NetworkService networkService, String startingUrl) {
    logger.atInfo().log("probing Argo CD - custom fingerprint phase");

    var uriAuthority = NetworkEndpointUtils.toUriAuthority(networkService.getNetworkEndpoint());
    var applicationsApiUrl = String.format("http://%s/%s", uriAuthority, "api/v1/applications");
    try {
      HttpHeaders apiApplicationsReqHeaders =
          HttpHeaders.builder().addHeader("Content-Type", "application/json").build();
      HttpResponse apiApplicationsResponse =
          httpClient.send(post(applicationsApiUrl).setHeaders(apiApplicationsReqHeaders).build());
      if (apiApplicationsResponse.status() == TEMPORARY_REDIRECT) {
        applicationsApiUrl = String.format("https://%s/%s", uriAuthority, "api/v1/applications");
        apiApplicationsResponse =
            httpClient.send(post(applicationsApiUrl).setHeaders(apiApplicationsReqHeaders).build());
      }
      if (apiApplicationsResponse.status() != HttpStatus.INTERNAL_SERVER_ERROR
          || apiApplicationsResponse.bodyString().isEmpty()) {
        return;
      }

      if (apiApplicationsResponse
          .bodyString()
          .get()
          .contains(
              "{\"error\":\"grpc: error while marshaling: proto: required field \\\"application\\\""
                  + " not set\",\"code\":13,\"message\":\"grpc: error while marshaling: "
                  + "proto: required field \\\"application\\\" not set\"}")) {
        software.add(
            DetectedSoftware.builder()
                .setSoftwareIdentity(SoftwareIdentity.newBuilder().setSoftware("argocd").build())
                .setRootPath(startingUrl)
                .setContentHashes(ImmutableMap.of())
                .build());
      }
    } catch (IOException e) {
      logger.atWarning().withCause(e).log("Unable to query '%s'.", applicationsApiUrl);
    }
  }

  private void checkForKubeflow(
      Set<DetectedSoftware> software, NetworkService networkService, String startingUrl) {
    logger.atInfo().log("probing KubeFlow Dex Login - custom fingerprint phase");

    var loginUrl = NetworkServiceUtils.buildWebApplicationRootUrl(networkService);
    try {
      HttpResponse loginPageResponse = httpClient.send(get(loginUrl).withEmptyHeaders().build());

      if (loginPageResponse.status() != HttpStatus.FORBIDDEN
          && loginPageResponse.bodyString().isEmpty()) {
        return;
      }

      if (loginPageResponse.bodyString().get().contains("<title>dex</title>")) {
        software.add(
            DetectedSoftware.builder()
                .setSoftwareIdentity(SoftwareIdentity.newBuilder().setSoftware("kubeflow").build())
                .setRootPath(startingUrl)
                .setContentHashes(ImmutableMap.of())
                .build());
      }
    } catch (IOException e) {
      logger.atWarning().withCause(e).log("Unable to query '%s'.", loginUrl);
    }
  }

  private void checkForAirbyte(
      Set<DetectedSoftware> software, NetworkService networkService, String startingUrl) {
    logger.atInfo().log("probing Airbyte root page - custom fingerprint phase");

    var rootUrl = NetworkServiceUtils.buildWebApplicationRootUrl(networkService);
    try {
      HttpResponse rootResponse = httpClient.send(get(rootUrl).withEmptyHeaders().build());
      // if the airbyte has basic authentication, the first condition will be pass
      // if the airbyte doesn't have any authentication second condition will be pass
      if (!((rootResponse.status() == HttpStatus.UNAUTHORIZED
              && rootResponse.bodyString().isPresent()
              && rootResponse.bodyString().get().contains("<title>Airbyte - Access Denied</title>"))
          || (rootResponse.status() == HttpStatus.OK
              && rootResponse.bodyString().isPresent()
              && rootResponse
                  .bodyString()
                  .get()
                  .contains(
                      "content=\"Airbyte is the turnkey open-source data integration platform that"
                          + " syncs data from applications, APIs and databases to"
                          + " warehouses.\"")))) {
        return;
      }
      software.add(
          DetectedSoftware.builder()
              .setSoftwareIdentity(SoftwareIdentity.newBuilder().setSoftware("airbyte").build())
              .setRootPath(startingUrl)
              .setContentHashes(ImmutableMap.of())
              .build());
    } catch (IOException e) {
      logger.atWarning().withCause(e).log("Unable to query '%s'.", rootUrl);
    }
  }

  private void checkForMcpServer(
      Set<DetectedSoftware> software, NetworkService networkService, String startingUrl) {
    logger.atInfo().log("probing MCP Server - custom fingerprint phase");

    if (checkMcpInitialize(networkService) || checkMcpPrematureRequest(networkService)) {
      software.add(
          DetectedSoftware.builder()
              .setSoftwareIdentity(SoftwareIdentity.newBuilder().setSoftware("MCP Server").build())
              .setRootPath(startingUrl)
              .setContentHashes(ImmutableMap.of())
              .build());
      logger.atInfo().log("checkForMcpServer: Added MCP Server software");
      return;
    }
    logger.atInfo().log("checkForMcpServer: No MCP Server detected");
  }

  private boolean checkMcpInitialize(NetworkService networkService) {
    String[] endpoints = {"mcp", "messages", ""};
    String requestId = "tsunami-mcp-scan";
    String payload =
        String.format(
            "{\"jsonrpc\": \"2.0\", \"id\": \"%s\", \"method\":"
                + " \"initialize\", \"params\": {\"protocolVersion\":"
                + " \"2024-11-05\", \"capabilities\": {}, \"clientInfo\":"
                + " {\"name\": \"TsunamiScanner\", \"version\": \"1.0.0\"}}}",
            requestId);

    for (String endpoint : endpoints) {
      var url = NetworkServiceUtils.buildWebApplicationRootUrl(networkService) + endpoint;
      try {
        logger.atInfo().log("MCP Initialize Check: Probing %s", url);
        HttpResponse response =
            httpClient.send(
                post(url)
                    .setHeaders(
                        HttpHeaders.builder()
                            .addHeader("Content-Type", "application/json")
                            .addHeader("Accept", "application/json, text/event-stream")
                            .build())
                    .setRequestBody(ByteString.copyFromUtf8(payload))
                    .build());
        logger.atInfo().log("MCP Initialize Check: Received status %d", response.status().code());

        if ((response.status() != HttpStatus.OK && response.status() != HttpStatus.ACCEPTED)
            || response.bodyString().isEmpty()) {
          continue;
        }
        String body = response.bodyString().get();
        logger.atInfo().log("MCP Initialize Check: Response body: %s", body);
        if (body.contains("\"jsonrpc\":\"2.0\"")
            && body.contains(String.format("\"id\":\"%s\"", requestId))
            && body.contains("\"result\":")
            && body.contains("\"protocolVersion\"")
            && body.contains("\"capabilities\"")
            && body.contains("\"serverInfo\"")) {
          logger.atInfo().log("MCP Initialize Check: Found MCP Server at %s", url);
          return true;
        }
        logger.atInfo().log("MCP Initialize Check: Body does not match criteria.");
      } catch (IOException e) {
        logger.atWarning().withCause(e).log("MCP Initialize Check: Unable to query '%s'.", url);
      }
    }
    logger.atInfo().log("MCP Initialize Check: Finished probes, no match.");
    return false;
  }

  private boolean checkMcpPrematureRequest(NetworkService networkService) {
    String[] endpoints = {"mcp", "messages", ""};
    String requestId = "tsunami-mcp-scan";
    String payload =
        String.format(
            "{\"method\": \"tools/list\", \"jsonrpc\": \"2.0\", \"id\":" + " \"%s\"}", requestId);

    for (String endpoint : endpoints) {
      var url = NetworkServiceUtils.buildWebApplicationRootUrl(networkService) + endpoint;
      try {
        logger.atInfo().log("MCP Premature Request Check: Probing %s", url);
        HttpResponse response =
            httpClient.send(
                post(url)
                    .setHeaders(
                        HttpHeaders.builder()
                            .addHeader("Content-Type", "application/json")
                            .addHeader("Accept", "application/json, text/event-stream")
                            .build())
                    .setRequestBody(ByteString.copyFromUtf8(payload))
                    .build());
        logger.atInfo().log(
            "MCP Premature Request Check: Received status %d", response.status().code());

        if ((response.status() == HttpStatus.BAD_REQUEST || response.status() == HttpStatus.OK)
            && response.bodyString().isPresent()) {
          String body = response.bodyString().get();
          logger.atInfo().log("MCP Premature Request Check: Response body: %s", body);

          if (body.contains("\"jsonrpc\":\"2.0\"")
              && body.contains(String.format("\"id\":\"%s\"", requestId))
              && body.contains("\"error\":")) {
            logger.atInfo().log("MCP Premature Request Check: Found MCP Server at %s", url);
            return true;
          }
          logger.atInfo().log("MCP Premature Request Check: Body does not match criteria.");
        }
      } catch (IOException e) {
        logger.atWarning().withCause(e).log(
            "MCP Premature Request Check: Unable to query '%s'.", url);
      }
    }
    return false;
  }
}
