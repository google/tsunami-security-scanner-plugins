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
package com.google.tsunami.plugins.detectors.rce.cve202697229;

import static com.google.common.base.Strings.isNullOrEmpty;
import static com.google.common.truth.Truth.assertThat;
import static com.google.common.truth.Truth.assertWithMessage;
import static com.google.common.truth.extensions.proto.ProtoTruth.assertThat;
import static com.google.tsunami.common.data.NetworkEndpointUtils.forIp;
import static com.google.tsunami.common.data.NetworkEndpointUtils.forIpAndPort;
import static com.google.tsunami.common.data.NetworkEndpointUtils.forIpHostnameAndPort;
import static java.nio.charset.StandardCharsets.UTF_8;

import com.google.common.base.Splitter;
import com.google.common.collect.ImmutableList;
import com.google.common.net.InetAddresses;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.inject.Guice;
import com.google.protobuf.util.Timestamps;
import com.google.tsunami.common.net.http.HttpClient;
import com.google.tsunami.common.net.http.HttpClientModule;
import com.google.tsunami.common.net.http.HttpStatus;
import com.google.tsunami.common.time.testing.FakeUtcClock;
import com.google.tsunami.common.time.testing.FakeUtcClockModule;
import com.google.tsunami.proto.AdditionalDetail;
import com.google.tsunami.proto.DetectionReport;
import com.google.tsunami.proto.DetectionReportList;
import com.google.tsunami.proto.DetectionStatus;
import com.google.tsunami.proto.NetworkService;
import com.google.tsunami.proto.ServiceContext;
import com.google.tsunami.proto.Severity;
import com.google.tsunami.proto.TargetInfo;
import com.google.tsunami.proto.TextData;
import com.google.tsunami.proto.TransportProtocol;
import com.google.tsunami.proto.Vulnerability;
import com.google.tsunami.proto.VulnerabilityId;
import com.google.tsunami.proto.WebServiceContext;
import java.io.IOException;
import java.net.URLDecoder;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicInteger;
import okhttp3.mockwebserver.Dispatcher;
import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;
import okhttp3.mockwebserver.RecordedRequest;
import okhttp3.mockwebserver.SocketPolicy;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.JUnit4;

/** Unit tests for {@link Cve202697229Detector}. */
@RunWith(JUnit4.class)
public final class Cve202697229DetectorTest {

  private static final String LOOPBACK_IP = "127.0.0.1";
  private static final Instant FIXED_INSTANT = Instant.parse("2026-12-03T10:00:00.00Z");
  private static final String SESSION_TOKEN = "sess_authenticated_tok";
  private static final String VULNERABLE_CI_LINT_ERROR =
      "jobs:tsunami_check:rules:rule:exists:regexp is invalid: undefined error code:"
          + " /(?~(?:\u0100[[:word:]][[:word:]][[:word:]][[:word:]]){0,100000(?#)})/";
  private static final String SANITIZED_VULNERABLE_CI_LINT_ERROR =
      "jobs:tsunami_check:rules:rule:exists:regexp is invalid: undefined error code:"
          + " /(?~(?: [[:word:]][[:word:]][[:word:]][[:word:]]){0,100000(?#)})/";

  private final FakeUtcClock fakeUtcClock = FakeUtcClock.create().setNow(FIXED_INSTANT);

  private MockWebServer mockWebServer;
  private HttpClient httpClient;

  @Before
  public void setUp() throws IOException {
    mockWebServer = new MockWebServer();
    mockWebServer.start(InetAddresses.forString(LOOPBACK_IP), 0);

    httpClient =
        Guice.createInjector(
                new FakeUtcClockModule(fakeUtcClock), new HttpClientModule.Builder().build())
            .getInstance(HttpClient.class);
  }

  @After
  public void tearDown() throws IOException {
    mockWebServer.shutdown();
  }

  @Test
  public void getAdvisories_returnsCriticalCve202697229Advisory() {
    Cve202697229Detector detector = new Cve202697229Detector(fakeUtcClock, httpClient, false);

    assertThat(detector.getAdvisories())
        .containsExactly(
            Vulnerability.newBuilder()
                .setMainId(
                    VulnerabilityId.newBuilder()
                        .setPublisher(Cve202697229Detector.VULNERABILITY_REPORT_PUBLISHER)
                        .setValue(Cve202697229Detector.VULNERABILITY_REPORT_ID))
                .addRelatedId(
                    VulnerabilityId.newBuilder().setPublisher("CVE").setValue("CVE-2026-97229"))
                .setSeverity(Severity.CRITICAL)
                .setTitle(Cve202697229Detector.VULNERABILITY_REPORT_TITLE)
                .setDescription(Cve202697229Detector.VULN_DESCRIPTION)
                .setRecommendation(Cve202697229Detector.VULN_RECOMMENDATION)
                .build());
  }

  @Test
  public void detect_whenDefaultCredentialsAndWritableProjectVulnerable_returnsVerifiedFinding() {
    FakeGitLabDispatcher gitLab = new FakeGitLabDispatcher();
    gitLab.acceptedUsername = "root";
    gitLab.acceptedPassword = "password";
    gitLab.projects =
        ImmutableList.of(
            new ProjectNode("team/read-only", false), new ProjectNode("team/ci-service", true));
    mockWebServer.setDispatcher(gitLab);

    Cve202697229Detector detector = new Cve202697229Detector(fakeUtcClock, httpClient, false);
    NetworkService service =
        NetworkService.newBuilder()
            .setNetworkEndpoint(
                forIpHostnameAndPort(LOOPBACK_IP, "gitlab.example.test", mockWebServer.getPort()))
            .setTransportProtocol(TransportProtocol.TCP)
            .setServiceName("http")
            .build();
    TargetInfo targetInfo = TargetInfo.newBuilder().addNetworkEndpoints(forIp(LOOPBACK_IP)).build();

    DetectionReportList reports = detector.detect(targetInfo, ImmutableList.of(service));

    String expectedRoot = "http://gitlab.example.test:" + mockWebServer.getPort();
    assertThat(reports)
        .isEqualTo(
            DetectionReportList.newBuilder()
                .addDetectionReports(
                    expectedReport(
                        targetInfo,
                        service,
                        expectedRoot,
                        "team/ci-service",
                        "default_credentials"))
                .build());
    assertThat(gitLab.loginAttempts).containsExactly("root:5iveL!fe", "root:password").inOrder();
    assertThat(gitLab.ciLintPayloads)
        .containsExactly(
            Cve202697229Detector.BENIGN_CI_YAML, Cve202697229Detector.OVERFLOW_PROBE_CI_YAML)
        .inOrder();
    assertThat(gitLab.deletedProjects).isEmpty();
  }

  @Test
  public void detect_whenRadanHttpOnSubpathAndMixedWithNonWebService_filtersAndDetectsSubpath() {
    FakeGitLabDispatcher gitLab = new FakeGitLabDispatcher();
    gitLab.subpathPrefix = "/gitlab";
    gitLab.acceptedUsername = "root";
    gitLab.acceptedPassword = "5iveL!fe";
    gitLab.projects = ImmutableList.of(new ProjectNode("root/subpath-proj", true));
    mockWebServer.setDispatcher(gitLab);

    Cve202697229Detector detector = new Cve202697229Detector(fakeUtcClock, httpClient, false);
    NetworkService nonWebSsh =
        NetworkService.newBuilder()
            .setNetworkEndpoint(forIpAndPort(LOOPBACK_IP, 1))
            .setTransportProtocol(TransportProtocol.TCP)
            .setServiceName("ssh")
            .build();
    NetworkService radanService =
        NetworkService.newBuilder()
            .setNetworkEndpoint(forIpAndPort(LOOPBACK_IP, mockWebServer.getPort()))
            .setTransportProtocol(TransportProtocol.TCP)
            .setServiceName("radan-http")
            .setServiceContext(
                ServiceContext.newBuilder()
                    .setWebServiceContext(
                        WebServiceContext.newBuilder().setApplicationRoot("/gitlab/")))
            .build();
    TargetInfo targetInfo = TargetInfo.newBuilder().addNetworkEndpoints(forIp(LOOPBACK_IP)).build();

    DetectionReportList reports =
        detector.detect(targetInfo, ImmutableList.of(nonWebSsh, radanService));

    String expectedRoot = "http://" + LOOPBACK_IP + ":" + mockWebServer.getPort() + "/gitlab";
    assertThat(reports)
        .isEqualTo(
            DetectionReportList.newBuilder()
                .addDetectionReports(
                    expectedReport(
                        targetInfo,
                        radanService,
                        expectedRoot,
                        "root/subpath-proj",
                        "default_credentials"))
                .build());
  }

  @Test
  public void detect_whenCrawledOrUnsafeApplicationRoot_fallsBackToBareWebRoot() {
    FakeGitLabDispatcher gitLab = new FakeGitLabDispatcher();
    gitLab.acceptedUsername = "root";
    gitLab.acceptedPassword = "5iveL!fe";
    gitLab.projects = ImmutableList.of(new ProjectNode("root/root-proj", true));
    mockWebServer.setDispatcher(gitLab);

    Cve202697229Detector detector = new Cve202697229Detector(fakeUtcClock, httpClient, false);
    NetworkService crawledSubpathSvc =
        httpService().toBuilder()
            .setServiceContext(
                ServiceContext.newBuilder()
                    .setWebServiceContext(
                        WebServiceContext.newBuilder().setApplicationRoot("/explore")))
            .build();
    NetworkService unsafeTraversalSvc =
        httpService().toBuilder()
            .setServiceContext(
                ServiceContext.newBuilder()
                    .setWebServiceContext(
                        WebServiceContext.newBuilder().setApplicationRoot("/../admin")))
            .build();
    TargetInfo targetInfo = TargetInfo.newBuilder().addNetworkEndpoints(forIp(LOOPBACK_IP)).build();

    String bareRoot = "http://" + LOOPBACK_IP + ":" + mockWebServer.getPort();
    DetectionReportList reports =
        detector.detect(targetInfo, ImmutableList.of(crawledSubpathSvc, unsafeTraversalSvc));

    assertThat(reports)
        .isEqualTo(
            DetectionReportList.newBuilder()
                .addDetectionReports(
                    expectedReport(
                        targetInfo,
                        crawledSubpathSvc,
                        bareRoot,
                        "root/root-proj",
                        "default_credentials"))
                .addDetectionReports(
                    expectedReport(
                        targetInfo,
                        unsafeTraversalSvc,
                        bareRoot,
                        "root/root-proj",
                        "default_credentials"))
                .build());
    assertThat(gitLab.requestedPaths).isNotEmpty();
    for (String path : gitLab.requestedPaths) {
      assertThat(path).doesNotContain("..");
      assertThat(path).doesNotContain("/admin");
    }
  }

  @Test
  public void detect_whenDefaultCredHasZeroProjectsAndSelfRegDisabled_skipsProjectCreation() {
    FakeGitLabDispatcher gitLab = new FakeGitLabDispatcher();
    gitLab.acceptedUsername = "admin";
    gitLab.acceptedPassword = "5iveL!fe";
    mockWebServer.setDispatcher(gitLab);

    Cve202697229Detector detector = new Cve202697229Detector(fakeUtcClock, httpClient, false);
    TargetInfo targetInfo = TargetInfo.newBuilder().addNetworkEndpoints(forIp(LOOPBACK_IP)).build();

    assertThat(
            detector.detect(targetInfo, ImmutableList.of(httpService())).getDetectionReportsList())
        .isEmpty();
    assertThat(gitLab.createdProjects).isEmpty();
  }

  @Test
  public void detect_whenDefaultCredHasZeroProjectsAndSelfRegEnabled_createsVerifiesAndDeletes() {
    FakeGitLabDispatcher gitLab = new FakeGitLabDispatcher();
    gitLab.acceptedUsername = "admin";
    gitLab.acceptedPassword = "5iveL!fe";
    gitLab.namespaceGid = "gid://gitlab/Namespaces::UserNamespace/12";
    gitLab.namespaceFullPath = "admin";
    mockWebServer.setDispatcher(gitLab);

    Cve202697229Detector detector = new Cve202697229Detector(fakeUtcClock, httpClient, true);
    NetworkService service = httpService();
    TargetInfo targetInfo = TargetInfo.newBuilder().addNetworkEndpoints(forIp(LOOPBACK_IP)).build();

    DetectionReportList reports = detector.detect(targetInfo, ImmutableList.of(service));

    assertThat(reports.getDetectionReportsList()).hasSize(1);
    assertThat(gitLab.createdProjects).hasSize(1);
    String createdPath = gitLab.createdProjects.get(0);
    assertThat(createdPath).startsWith("admin/glcheck-");
    assertThat(gitLab.deletedProjects).containsExactly(createdPath);
    assertThat(reports.getDetectionReports(0))
        .isEqualTo(
            expectedReport(
                targetInfo,
                service,
                "http://" + LOOPBACK_IP + ":" + mockWebServer.getPort(),
                createdPath,
                "default_credentials"));
  }

  @Test
  public void
      detect_whenOpenSelfRegistrationVulnerable_registersVerifiesAndCleansUpProjectAndUser() {
    FakeGitLabDispatcher gitLab = new FakeGitLabDispatcher();
    gitLab.allowSelfRegistration = true;
    gitLab.namespaceGid = "gid://gitlab/Namespaces::UserNamespace/77";
    gitLab.namespaceFullPath = "ephemeral_ns";
    mockWebServer.setDispatcher(gitLab);

    Cve202697229Detector detector = new Cve202697229Detector(fakeUtcClock, httpClient, true);
    NetworkService service = httpService();
    TargetInfo targetInfo = TargetInfo.newBuilder().addNetworkEndpoints(forIp(LOOPBACK_IP)).build();

    DetectionReportList reports = detector.detect(targetInfo, ImmutableList.of(service));

    assertThat(gitLab.loginAttempts).hasSize(3);
    assertThat(gitLab.registeredUsers).hasSize(1);
    String regUser = gitLab.registeredUsers.get(0);
    assertThat(regUser).startsWith("glcheck_");
    assertThat(gitLab.deletedUsers).containsExactly(regUser);

    assertThat(gitLab.createdProjects).hasSize(1);
    String projPath = gitLab.createdProjects.get(0);
    assertThat(projPath).startsWith("ephemeral_ns/glcheck-");
    assertThat(gitLab.deletedProjects).containsExactly(projPath);

    assertThat(reports)
        .isEqualTo(
            DetectionReportList.newBuilder()
                .addDetectionReports(
                    expectedReport(
                        targetInfo,
                        service,
                        "http://" + LOOPBACK_IP + ":" + mockWebServer.getPort(),
                        projPath,
                        "self_registration"))
                .build());
  }

  @Test
  public void detect_whenSelfRegistrationDisabledAndDefaultCredentialsFail_doesNotRegisterUser() {
    FakeGitLabDispatcher gitLab = new FakeGitLabDispatcher();
    gitLab.customCookieName = "non_gitlab_cookie";
    gitLab.allowSelfRegistration = true;
    mockWebServer.setDispatcher(gitLab);

    Cve202697229Detector detector = new Cve202697229Detector(fakeUtcClock, httpClient, false);
    NetworkService service = httpService();
    TargetInfo targetInfo = TargetInfo.newBuilder().addNetworkEndpoints(forIp(LOOPBACK_IP)).build();

    assertThat(detector.detect(targetInfo, ImmutableList.of(service)).getDetectionReportsList())
        .isEmpty();
    assertThat(gitLab.loginAttempts).hasSize(3);
    assertThat(gitLab.registeredUsers).isEmpty();
  }

  @Test
  public void detect_whenSelfRegistrationPatched_deletesProjectAndUserAndReturnsEmpty() {
    FakeGitLabDispatcher gitLab = new FakeGitLabDispatcher();
    gitLab.allowSelfRegistration = true;
    gitLab.patchedOnigmo = true;
    gitLab.namespaceFullPath = "patched_ns";
    mockWebServer.setDispatcher(gitLab);

    Cve202697229Detector detector = new Cve202697229Detector(fakeUtcClock, httpClient, true);
    TargetInfo targetInfo = TargetInfo.newBuilder().addNetworkEndpoints(forIp(LOOPBACK_IP)).build();

    assertThat(
            detector.detect(targetInfo, ImmutableList.of(httpService())).getDetectionReportsList())
        .isEmpty();
    assertThat(gitLab.registeredUsers).hasSize(1);
    assertThat(gitLab.deletedUsers).isEqualTo(gitLab.registeredUsers);
    assertThat(gitLab.createdProjects).hasSize(1);
    assertThat(gitLab.deletedProjects).isEqualTo(gitLab.createdProjects);
  }

  @Test
  public void detect_whenSelfRegistrationProjectCreationFails_stillDeletesSelfRegisteredUser() {
    FakeGitLabDispatcher gitLab = new FakeGitLabDispatcher();
    gitLab.allowSelfRegistration = true;
    gitLab.createProjectStatus = 422;
    mockWebServer.setDispatcher(gitLab);

    Cve202697229Detector detector = new Cve202697229Detector(fakeUtcClock, httpClient, true);
    TargetInfo targetInfo = TargetInfo.newBuilder().addNetworkEndpoints(forIp(LOOPBACK_IP)).build();

    assertThat(
            detector.detect(targetInfo, ImmutableList.of(httpService())).getDetectionReportsList())
        .isEmpty();
    assertThat(gitLab.registeredUsers).hasSize(1);
    assertThat(gitLab.deletedUsers).isEqualTo(gitLab.registeredUsers);
  }

  @Test
  public void detect_whenSelfRegistrationRequiresAdminApproval_abortsWithoutCreatingProject() {
    FakeGitLabDispatcher gitLab = new FakeGitLabDispatcher();
    gitLab.allowSelfRegistration = true;
    gitLab.signUpRedirectLocation = "/users/almost_there";
    mockWebServer.setDispatcher(gitLab);

    Cve202697229Detector detector = new Cve202697229Detector(fakeUtcClock, httpClient, true);
    TargetInfo targetInfo = TargetInfo.newBuilder().addNetworkEndpoints(forIp(LOOPBACK_IP)).build();

    assertThat(
            detector.detect(targetInfo, ImmutableList.of(httpService())).getDetectionReportsList())
        .isEmpty();
    assertThat(gitLab.createdProjects).isEmpty();
  }

  @Test
  public void detect_whenPatchedGitLabWithDefaultCredentials_shortCircuitsWithoutFurtherLogins() {
    FakeGitLabDispatcher gitLab = new FakeGitLabDispatcher();
    gitLab.acceptedUsername = "root";
    gitLab.acceptedPassword = "5iveL!fe";
    gitLab.allowSelfRegistration = true;
    gitLab.patchedOnigmo = true;
    gitLab.projects = ImmutableList.of(new ProjectNode("root/patched", true));
    mockWebServer.setDispatcher(gitLab);

    Cve202697229Detector detector = new Cve202697229Detector(fakeUtcClock, httpClient, true);
    NetworkService service = httpService();
    TargetInfo targetInfo = TargetInfo.newBuilder().addNetworkEndpoints(forIp(LOOPBACK_IP)).build();

    assertThat(detector.detect(targetInfo, ImmutableList.of(service)).getDetectionReportsList())
        .isEmpty();
    assertThat(gitLab.loginAttempts).containsExactly("root:5iveL!fe");
    assertThat(gitLab.registeredUsers).isEmpty();
  }

  private record NegativeCase(String name, Dispatcher dispatcher) {}

  @Test
  public void detect_negativeConfoundersEchoPatchedNonGitLabAndMalformedResponses_returnsEmpty() {
    TargetInfo targetInfo = TargetInfo.newBuilder().addNetworkEndpoints(forIp(LOOPBACK_IP)).build();
    NetworkService service = httpService();
    Cve202697229Detector detector = new Cve202697229Detector(fakeUtcClock, httpClient, true);

    ImmutableList<NegativeCase> negativeCases =
        ImmutableList.of(
            new NegativeCase(
                "raw_http_echo_server",
                new Dispatcher() {
                  @Override
                  public MockResponse dispatch(RecordedRequest request) {
                    String ct = request.getHeader("Content-Type");
                    return new MockResponse()
                        .setResponseCode(HttpStatus.OK.code())
                        .setHeader("Content-Type", ct != null ? ct : "text/plain")
                        .setBody(request.getBody().readUtf8());
                  }
                }),
            new NegativeCase(
                "non_gitlab_portal_with_csrf",
                new Dispatcher() {
                  @Override
                  public MockResponse dispatch(RecordedRequest request) {
                    return new MockResponse()
                        .setResponseCode(HttpStatus.OK.code())
                        .setBody(
                            "<html><head><meta name=\"csrf-token\" content=\"tok\">"
                                + "<meta property=\"og:site_name\" content=\"OtherPortal\"></head>"
                                + "<body>Generic Portal</body></html>");
                  }
                }),
            new NegativeCase(
                "gitlab_marker_without_csrf", createNegativeGitLab(g -> g.omitSignInCsrf = true)),
            new NegativeCase(
                "pre_19_2_gitlab_rejecting_benign_regexp",
                createNegativeGitLab(g ->
                    g.benignCiLintRawBody =
                        "{\"valid\":false,\"errors\":[\"unknown key: regexp\"],\"jobs\":[]}")),
            new NegativeCase(
                "benign_ci_lint_missing_expected_job",
                createNegativeGitLab(g ->
                    g.benignCiLintRawBody =
                        "{\"valid\":true,\"errors\":[],\"jobs\":[{\"name\":\"other\"}]}")),
            new NegativeCase(
                "unrelated_probe_error", createNegativeGitLab(g -> g.unrelatedProbeError = true)),
            new NegativeCase(
                "ci_lint_html_content_type",
                createNegativeGitLab(g -> g.ciLintContentType = "text/html; charset=utf-8")),
            new NegativeCase(
                "ci_lint_malformed_json",
                createNegativeGitLab(g -> g.benignCiLintRawBody = "{malformed-json")),
            new NegativeCase(
                "login_redirect_password_reset_challenge",
                createNegativeGitLab(
                    g -> g.loginRedirectLocation = "/users/password/edit?reset_password_token=1")),
            new NegativeCase(
                "sign_in_503",
                new Dispatcher() {
                  @Override
                  public MockResponse dispatch(RecordedRequest request) {
                    return new MockResponse()
                        .setResponseCode(HttpStatus.SERVICE_UNAVAILABLE.code());
                  }
                }),
            new NegativeCase(
                "login_200_and_signup_missing_form",
                createNegativeGitLab(g -> {
                  g.loginPostStatus = HttpStatus.OK.code();
                  g.allowSelfRegistration = true;
                  g.omitSignUpForm = true;
                })),
            new NegativeCase(
                "login_302_without_location_and_signup_missing_csrf",
                createNegativeGitLab(g -> {
                  g.omitLoginLocation = true;
                  g.allowSelfRegistration = true;
                  g.omitSignUpCsrf = true;
                })),
            new NegativeCase(
                "malformed_redirect_uri_and_selfreg_dashboard_500",
                createNegativeGitLab(g -> {
                  g.loginRedirectLocation = "http://[::1/users/sign_in";
                  g.allowSelfRegistration = true;
                  g.dashboardStatus = HttpStatus.INTERNAL_SERVER_ERROR.code();
                  g.omitAccountToken = true;
                })),
            new NegativeCase(
                "admin_dashboard_missing_csrf",
                createNegativeGitLab(g -> g.omitDashboardCsrf = true)),
            new NegativeCase(
                "graphql_non_object_and_bad_namespace_gid",
                createNegativeGitLab(g -> {
                  g.projectsRawBody = "[]";
                  g.currentUserRawBody =
                      "{\"data\":{\"currentUser\":{\"namespace\":{\"id\":\"badgid\",\"fullPath\":\"root\"}}}}";
                })),
            new NegativeCase(
                "ephemeral_admin_project_on_patched_gitlab",
                createNegativeGitLab(g -> {
                  g.projects = ImmutableList.of();
                  g.patchedOnigmo = true;
                })),
            new NegativeCase(
                "ci_lint_403_forbidden",
                createNegativeGitLab(g -> g.ciLintStatus = HttpStatus.FORBIDDEN.code())),
            new NegativeCase(
                "socket_disconnect_at_start",
                new Dispatcher() {
                  @Override
                  public MockResponse dispatch(RecordedRequest request) {
                    return new MockResponse().setSocketPolicy(SocketPolicy.DISCONNECT_AT_START);
                  }
                }));

    for (NegativeCase tc : negativeCases) {
      mockWebServer.setDispatcher(tc.dispatcher());
      assertWithMessage("case=%s", tc.name())
          .that(detector.detect(targetInfo, ImmutableList.of(service)).getDetectionReportsList())
          .isEmpty();
    }
  }

  @Test
  public void
      detect_whenUnsafeGraphQlPathsAndAlternateHtmlTokenFormats_skipsUnsafeAndDetectsValid() {
    FakeGitLabDispatcher gitLab = new FakeGitLabDispatcher();
    gitLab.cookieOnlyMarker = true;
    gitLab.customCookieName = "corp_gitlab_session";
    gitLab.metaContentFirst = true;
    gitLab.reversedInputAttrs = true;
    gitLab.acceptedUsername = "root";
    gitLab.acceptedPassword = "5iveL!fe";
    gitLab.projects =
        ImmutableList.of(
            new ProjectNode("../admin/traversal", true),
            new ProjectNode("/leading/slash", true),
            new ProjectNode("?leading-query", true),
            new ProjectNode("bad?query=1", true),
            new ProjectNode("nonascii\u0080path", true),
            new ProjectNode(
                "org/" + "a".repeat(Cve202697229Detector.MAX_RELATIVE_PATH_LENGTH), true),
            new ProjectNode("safe-org/safe-repo", true));
    mockWebServer.setDispatcher(gitLab);

    Cve202697229Detector detector = new Cve202697229Detector(fakeUtcClock, httpClient, false);
    NetworkService service = httpService();
    TargetInfo targetInfo = TargetInfo.newBuilder().addNetworkEndpoints(forIp(LOOPBACK_IP)).build();

    DetectionReportList reports = detector.detect(targetInfo, ImmutableList.of(service));

    assertThat(reports)
        .isEqualTo(
            DetectionReportList.newBuilder()
                .addDetectionReports(
                    expectedReport(
                        targetInfo,
                        service,
                        "http://" + LOOPBACK_IP + ":" + mockWebServer.getPort(),
                        "safe-org/safe-repo",
                        "default_credentials"))
                .build());
  }

  @Test
  public void detect_whenSelfRegistrationRunsTwice_usesFreshRandomPasswordPerRegistration() {
    FakeGitLabDispatcher gitLab = new FakeGitLabDispatcher();
    gitLab.allowSelfRegistration = true;
    gitLab.patchedOnigmo = true;
    mockWebServer.setDispatcher(gitLab);

    Cve202697229Detector detector = new Cve202697229Detector(fakeUtcClock, httpClient, true);
    TargetInfo targetInfo = TargetInfo.newBuilder().addNetworkEndpoints(forIp(LOOPBACK_IP)).build();
    NetworkService service = httpService();

    assertThat(detector.detect(targetInfo, ImmutableList.of(service)).getDetectionReportsList())
        .isEmpty();
    assertThat(detector.detect(targetInfo, ImmutableList.of(service)).getDetectionReportsList())
        .isEmpty();

    assertThat(gitLab.registeredPasswords).hasSize(2);
    assertThat(gitLab.registeredPasswords.get(0).length()).isAtLeast(16);
    assertThat(gitLab.registeredPasswords.get(0)).isNotEqualTo(gitLab.registeredPasswords.get(1));
    assertThat(gitLab.deletedPasswords).isEqualTo(gitLab.registeredPasswords);
    assertThat(gitLab.registeredUsers).hasSize(2);
    assertThat(gitLab.registeredUsers.get(0)).isNotEqualTo(gitLab.registeredUsers.get(1));
    assertThat(gitLab.createdProjects).hasSize(2);
    assertThat(gitLab.createdProjects.get(0)).isNotEqualTo(gitLab.createdProjects.get(1));
  }

  @Test
  public void detect_whenHostileCiLintErrorHasControlCharsAndExcessLength_sanitizesAndTruncates() {
    FakeGitLabDispatcher gitLab = new FakeGitLabDispatcher();
    gitLab.acceptedUsername = "root";
    gitLab.acceptedPassword = "5iveL!fe";
    gitLab.projects = ImmutableList.of(new ProjectNode("root/hostile", true));
    gitLab.customVulnerableError =
        "jobs:tsunami_check:regexp is invalid:\r\n\u001b[31m\u0000 undefined error code "
            + "x".repeat(400);
    mockWebServer.setDispatcher(gitLab);

    Cve202697229Detector detector = new Cve202697229Detector(fakeUtcClock, httpClient, false);
    TargetInfo targetInfo = TargetInfo.newBuilder().addNetworkEndpoints(forIp(LOOPBACK_IP)).build();

    DetectionReportList reports = detector.detect(targetInfo, ImmutableList.of(httpService()));

    assertThat(reports.getDetectionReportsList()).hasSize(1);
    String detailText =
        reports
            .getDetectionReports(0)
            .getVulnerability()
            .getAdditionalDetails(0)
            .getTextData()
            .getText();
    assertThat(detailText).doesNotContain("\r");
    assertThat(detailText).doesNotContain("\n");
    assertThat(detailText).doesNotContain("\u001b");
    assertThat(detailText).doesNotContain("\u0000");
    assertThat(detailText).endsWith("...");
    int prefixIdx = detailText.indexOf("): ");
    assertThat(prefixIdx).isGreaterThan(0);
    assertThat(detailText.substring(prefixIdx + 3).length())
        .isAtMost(Cve202697229Detector.MAX_ERROR_DETAIL_LENGTH);
  }

  @Test
  public void detect_whenFormAndInputHaveHyphenatedDataAttributes_extractsRealAuthenticityToken() {
    FakeGitLabDispatcher gitLab = new FakeGitLabDispatcher();
    gitLab.acceptedUsername = "root";
    gitLab.acceptedPassword = "5iveL!fe";
    gitLab.projects = ImmutableList.of(new ProjectNode("root/snowplow", true));
    gitLab.customSignInBody =
        "<html><body data-page=\"sessions:new\">"
            + "<form data-track-action=\"submit\" action=\"/users/sign_in\" method=\"post\">"
            + "<input type=\"hidden\" data-name=\"authenticity_token\" value=\"decoy-tok\">"
            + "<input type=\"hidden\" data-name=\"other\" data-value=\"stale-tok\""
            + " name=\"authenticity_token\" value=\"form-csrf-tok\">"
            + "</form></body></html>";
    mockWebServer.setDispatcher(gitLab);

    Cve202697229Detector detector =
        new Cve202697229Detector(fakeUtcClock, httpClient, /* enableSelfRegistration= */ false);
    NetworkService service = httpService();
    TargetInfo targetInfo = TargetInfo.newBuilder().addNetworkEndpoints(forIp(LOOPBACK_IP)).build();

    DetectionReportList reports = detector.detect(targetInfo, ImmutableList.of(service));

    assertThat(reports)
        .isEqualTo(
            DetectionReportList.newBuilder()
                .addDetectionReports(
                    expectedReport(
                        targetInfo,
                        service,
                        "http://" + LOOPBACK_IP + ":" + mockWebServer.getPort(),
                        "root/snowplow",
                        "default_credentials"))
                .build());
    assertThat(gitLab.submittedSignInTokens).containsExactly("form-csrf-tok");
  }

  @Test
  public void detect_whenDashboardCsrfContainsControlChars_handlesSafelyAndContinuesOtherServices()
      throws IOException {
    FakeGitLabDispatcher hostileGitLab = new FakeGitLabDispatcher();
    hostileGitLab.acceptedUsername = "root";
    hostileGitLab.acceptedPassword = "5iveL!fe";
    hostileGitLab.customDashboardCsrf = "tok\r\nInjected: bad";
    mockWebServer.setDispatcher(hostileGitLab);

    MockWebServer secondServer = new MockWebServer();
    secondServer.start(InetAddresses.forString(LOOPBACK_IP), 0);
    try {
      FakeGitLabDispatcher healthyGitLab = new FakeGitLabDispatcher();
      healthyGitLab.acceptedUsername = "root";
      healthyGitLab.acceptedPassword = "5iveL!fe";
      healthyGitLab.projects = ImmutableList.of(new ProjectNode("root/healthy", true));
      secondServer.setDispatcher(healthyGitLab);

      NetworkService hostileSvc = httpService();
      NetworkService healthySvc =
          NetworkService.newBuilder()
              .setNetworkEndpoint(forIpAndPort(LOOPBACK_IP, secondServer.getPort()))
              .setTransportProtocol(TransportProtocol.TCP)
              .setServiceName("http")
              .build();
      TargetInfo targetInfo =
          TargetInfo.newBuilder().addNetworkEndpoints(forIp(LOOPBACK_IP)).build();

      Cve202697229Detector detector = new Cve202697229Detector(fakeUtcClock, httpClient, false);
      DetectionReportList reports =
          detector.detect(targetInfo, ImmutableList.of(hostileSvc, healthySvc));

      assertThat(reports)
          .isEqualTo(
              DetectionReportList.newBuilder()
                  .addDetectionReports(
                      expectedReport(
                          targetInfo,
                          healthySvc,
                          "http://" + LOOPBACK_IP + ":" + secondServer.getPort(),
                          "root/healthy",
                          "default_credentials"))
                  .build());
      // Proves META_CSRF_PATTERN_1 rejected the hostile token before /api/graphql
      // (otherwise root:5iveL!fe would short-circuit after 1 login via authenticatedSafe()).
      assertThat(hostileGitLab.loginAttempts).hasSize(3);
    } finally {
      secondServer.shutdown();
    }
  }

  @Test
  public void detect_whenHostileSetCookieTriggersHeaderValidationError_containsAndContinues()
      throws IOException {
    mockWebServer.setDispatcher(
        new Dispatcher() {
          @Override
          public MockResponse dispatch(RecordedRequest request) {
            return new MockResponse()
                .setResponseCode(HttpStatus.OK.code())
                .addHeaderLenient("Set-Cookie", "_gitlab_session=bad\u007fval; Path=/")
                .setBody(
                    "<html><body data-page=\"sessions:new\">"
                        + "<form action=\"/users/sign_in\" method=\"post\">"
                        + "<input name=\"authenticity_token\" value=\"tok\">"
                        + "</form></body></html>");
          }
        });

    MockWebServer secondServer = new MockWebServer();
    secondServer.start(InetAddresses.forString(LOOPBACK_IP), 0);
    try {
      FakeGitLabDispatcher healthyGitLab = new FakeGitLabDispatcher();
      healthyGitLab.acceptedUsername = "root";
      healthyGitLab.acceptedPassword = "5iveL!fe";
      healthyGitLab.projects = ImmutableList.of(new ProjectNode("root/after-bad-cookie", true));
      secondServer.setDispatcher(healthyGitLab);

      NetworkService hostileSvc = httpService();
      NetworkService healthySvc =
          NetworkService.newBuilder()
              .setNetworkEndpoint(forIpAndPort(LOOPBACK_IP, secondServer.getPort()))
              .setTransportProtocol(TransportProtocol.TCP)
              .setServiceName("http")
              .build();
      TargetInfo targetInfo =
          TargetInfo.newBuilder().addNetworkEndpoints(forIp(LOOPBACK_IP)).build();

      Cve202697229Detector detector = new Cve202697229Detector(fakeUtcClock, httpClient, false);
      DetectionReportList reports =
          detector.detect(targetInfo, ImmutableList.of(hostileSvc, healthySvc));

      assertThat(reports)
          .isEqualTo(
              DetectionReportList.newBuilder()
                  .addDetectionReports(
                      expectedReport(
                          targetInfo,
                          healthySvc,
                          "http://" + LOOPBACK_IP + ":" + secondServer.getPort(),
                          "root/after-bad-cookie",
                          "default_credentials"))
                  .build());
    } finally {
      secondServer.shutdown();
    }
  }

  @Test
  public void detect_whenPathologicalUnclosedFormHtml_completesQuicklyWithoutStalling() {
    String unclosedForms = "<form action=\"\" ".repeat(20_000);
    String repeatedOpenForms = "<form action=\"/users/sign_in\">".repeat(20_000) + "</form>";
    String repeatedUnclosedMatchingForms = "<form action=\"/users/sign_in\">".repeat(20_000);
    Cve202697229Detector detector =
        new Cve202697229Detector(fakeUtcClock, httpClient, /* enableSelfRegistration= */ false);
    TargetInfo targetInfo = TargetInfo.newBuilder().addNetworkEndpoints(forIp(LOOPBACK_IP)).build();
    NetworkService service = httpService();

    for (String hostileBody :
        ImmutableList.of(unclosedForms, repeatedOpenForms, repeatedUnclosedMatchingForms)) {
      mockWebServer.setDispatcher(
          new Dispatcher() {
            @Override
            public MockResponse dispatch(RecordedRequest request) {
              return new MockResponse()
                  .setResponseCode(HttpStatus.OK.code())
                  .addHeader("Set-Cookie", "_gitlab_session=anon; Path=/")
                  .setBody(hostileBody);
            }
          });
      assertThat(detector.detect(targetInfo, ImmutableList.of(service)).getDetectionReportsList())
          .isEmpty();
    }
  }

  @Test
  public void detect_whenSignInPageCheckFails_shortCircuitsBeforeCredentialOrSignupProbes() {
    TargetInfo targetInfo = TargetInfo.newBuilder().addNetworkEndpoints(forIp(LOOPBACK_IP)).build();
    NetworkService service = httpService();
    Cve202697229Detector detector = new Cve202697229Detector(fakeUtcClock, httpClient, true);

    // Case 1: Non-200 status even when body has valid GitLab HTML markers + CSRF token.
    FakeGitLabDispatcher nonOkWithMarkers = new FakeGitLabDispatcher();
    nonOkWithMarkers.signInGetStatus = HttpStatus.SERVICE_UNAVAILABLE.code();
    nonOkWithMarkers.allowSelfRegistration = true;
    mockWebServer.setDispatcher(nonOkWithMarkers);
    assertThat(detector.detect(targetInfo, ImmutableList.of(service)).getDetectionReportsList())
        .isEmpty();
    assertThat(nonOkWithMarkers.signInGetCount.get()).isEqualTo(1);
    assertThat(nonOkWithMarkers.loginAttempts).isEmpty();
    assertThat(nonOkWithMarkers.registeredUsers).isEmpty();

    // Case 2: 200 OK with GitLab markers + cookie, but missing CSRF/form token.
    FakeGitLabDispatcher missingCsrfWithMarkers = new FakeGitLabDispatcher();
    missingCsrfWithMarkers.omitSignInCsrf = true;
    missingCsrfWithMarkers.allowSelfRegistration = true;
    mockWebServer.setDispatcher(missingCsrfWithMarkers);
    assertThat(detector.detect(targetInfo, ImmutableList.of(service)).getDetectionReportsList())
        .isEmpty();
    assertThat(missingCsrfWithMarkers.signInGetCount.get()).isEqualTo(1);
    assertThat(missingCsrfWithMarkers.loginAttempts).isEmpty();
    assertThat(missingCsrfWithMarkers.registeredUsers).isEmpty();

    // Case 3: Non-GitLab page with content="GitLab" but without property="og:site_name" or cookie.
    FakeGitLabDispatcher contentGitlabWithoutOgSiteName = new FakeGitLabDispatcher();
    contentGitlabWithoutOgSiteName.customCookieName = "other_session";
    contentGitlabWithoutOgSiteName.customSignInBody =
        "<html><head><meta name=\"csrf-token\" content=\"tok\">"
            + "<meta name=\"description\" content=\"GitLab\"></head><body>Portal</body></html>";
    contentGitlabWithoutOgSiteName.allowSelfRegistration = true;
    mockWebServer.setDispatcher(contentGitlabWithoutOgSiteName);
    assertThat(detector.detect(targetInfo, ImmutableList.of(service)).getDetectionReportsList())
        .isEmpty();
    assertThat(contentGitlabWithoutOgSiteName.signInGetCount.get()).isEqualTo(1);
    assertThat(contentGitlabWithoutOgSiteName.loginAttempts).isEmpty();
    assertThat(contentGitlabWithoutOgSiteName.registeredUsers).isEmpty();
  }

  @Test
  public void detect_whenSignInDegradesDuringCredentialAttempt_skipsAttemptAndContinues() {
    TargetInfo targetInfo = TargetInfo.newBuilder().addNetworkEndpoints(forIp(LOOPBACK_IP)).build();
    NetworkService service = httpService();
    Cve202697229Detector detector = new Cve202697229Detector(fakeUtcClock, httpClient, false);

    // First credential's GET /users/sign_in gets 503; second succeeds with root/password.
    FakeGitLabDispatcher transient503 = new FakeGitLabDispatcher();
    transient503.acceptedUsername = "root";
    transient503.acceptedPassword = "password";
    transient503.projects = ImmutableList.of(new ProjectNode("root/recovered", true));
    transient503.failSignInGetOnCall = 2;
    mockWebServer.setDispatcher(transient503);
    assertThat(detector.detect(targetInfo, ImmutableList.of(service)).getDetectionReportsList())
        .hasSize(1);
    assertThat(transient503.loginAttempts).containsExactly("root:password");

    // First credential's GET /users/sign_in omits CSRF token; second succeeds with root/password.
    FakeGitLabDispatcher transientMissingToken = new FakeGitLabDispatcher();
    transientMissingToken.acceptedUsername = "root";
    transientMissingToken.acceptedPassword = "password";
    transientMissingToken.projects = ImmutableList.of(new ProjectNode("root/recovered2", true));
    transientMissingToken.omitSignInCsrfOnCall = 2;
    mockWebServer.setDispatcher(transientMissingToken);
    assertThat(detector.detect(targetInfo, ImmutableList.of(service)).getDetectionReportsList())
        .hasSize(1);
    assertThat(transientMissingToken.loginAttempts).containsExactly("root:password");
  }

  @Test
  public void detect_whenNonGitLabCookieAndWindowGonMarker_recognizesSignInPageAndDetects() {
    assertRecognizesSignInMarker("<script>window.gon={};</script>");
  }

  @Test
  public void detect_whenNonGitLabCookieAndOgSiteNameMarker_recognizesSignInPageAndDetects() {
    assertRecognizesSignInMarker("<meta property=\"og:site_name\" content=\"GitLab\">");
  }

  @Test
  public void detect_whenNonGitLabCookieAndSessionsNewMarker_recognizesSignInPageAndDetects() {
    assertRecognizesSignInMarker("<div data-page=\"sessions:new\"></div>");
  }

  @Test
  public void detect_whenNonGitLabCookieAndInitialSetupMarker_recognizesSignInPageAndDetects() {
    assertRecognizesSignInMarker("<div data-page=\"initial_setup:new\"></div>");
  }

  private void assertRecognizesSignInMarker(String marker) {
    TargetInfo targetInfo = TargetInfo.newBuilder().addNetworkEndpoints(forIp(LOOPBACK_IP)).build();
    NetworkService service = httpService();
    Cve202697229Detector detector =
        new Cve202697229Detector(fakeUtcClock, httpClient, /* enableSelfRegistration= */ false);

    FakeGitLabDispatcher gitLab = new FakeGitLabDispatcher();
    gitLab.customCookieName = "proxy_session_id";
    gitLab.acceptedUsername = "root";
    gitLab.acceptedPassword = "5iveL!fe";
    gitLab.projects = ImmutableList.of(new ProjectNode("root/marker-proj", true));
    gitLab.customSignInBody =
        "<html><head>"
            + marker
            + "</head><body><form action=\"/users/sign_in\" method=\"post\">"
            + "<input type=\"hidden\" name=\"authenticity_token\" value=\"form-csrf-tok\">"
            + "</form></body></html>";
    mockWebServer.setDispatcher(gitLab);

    DetectionReportList reports = detector.detect(targetInfo, ImmutableList.of(service));

    assertThat(reports.getDetectionReportsList()).hasSize(1);
  }

  @Test
  public void detect_whenSignUpReturnsNonOkStatus_doesNotRegisterUser() {
    FakeGitLabDispatcher gitLab = new FakeGitLabDispatcher();
    gitLab.allowSelfRegistration = true;
    gitLab.signUpGetStatus = HttpStatus.SERVICE_UNAVAILABLE.code();
    mockWebServer.setDispatcher(gitLab);

    Cve202697229Detector detector =
        new Cve202697229Detector(fakeUtcClock, httpClient, /* enableSelfRegistration= */ true);
    TargetInfo targetInfo = TargetInfo.newBuilder().addNetworkEndpoints(forIp(LOOPBACK_IP)).build();

    DetectionReportList reports = detector.detect(targetInfo, ImmutableList.of(httpService()));

    assertThat(reports.getDetectionReportsList()).isEmpty();
    assertThat(gitLab.registeredUsers).isEmpty();
  }

  @Test
  public void detect_whenLoginRedirectsToSignInWithQuery_rejectsAuth() {
    FakeGitLabDispatcher gitLab = new FakeGitLabDispatcher();
    gitLab.acceptedUsername = "root";
    gitLab.acceptedPassword = "5iveL!fe";
    gitLab.projects = ImmutableList.of(new ProjectNode("root/proj", true));
    gitLab.loginRedirectLocation = "http://gitlab.local/users/sign_in?redirect_to_referer=yes";
    mockWebServer.setDispatcher(gitLab);

    Cve202697229Detector detector =
        new Cve202697229Detector(fakeUtcClock, httpClient, /* enableSelfRegistration= */ false);
    TargetInfo targetInfo = TargetInfo.newBuilder().addNetworkEndpoints(forIp(LOOPBACK_IP)).build();

    DetectionReportList reports = detector.detect(targetInfo, ImmutableList.of(httpService()));

    assertThat(reports.getDetectionReportsList()).isEmpty();
  }

  @Test
  public void detect_whenNamespaceGidEndsWithTrailingSlash_abortsProjectSetup() {
    FakeGitLabDispatcher gitLab = new FakeGitLabDispatcher();
    gitLab.allowSelfRegistration = true;
    gitLab.namespaceGid = "gid://gitlab/Namespaces::UserNamespace/";
    mockWebServer.setDispatcher(gitLab);

    Cve202697229Detector detector =
        new Cve202697229Detector(fakeUtcClock, httpClient, /* enableSelfRegistration= */ true);
    TargetInfo targetInfo = TargetInfo.newBuilder().addNetworkEndpoints(forIp(LOOPBACK_IP)).build();

    DetectionReportList reports = detector.detect(targetInfo, ImmutableList.of(httpService()));

    assertThat(reports.getDetectionReportsList()).isEmpty();
    assertThat(gitLab.createdProjects).isEmpty();
  }

  @Test
  public void detect_whenOverflowProbeReturnsValidTrueWithError_doesNotReport() {
    FakeGitLabDispatcher gitLab = new FakeGitLabDispatcher();
    gitLab.acceptedUsername = "root";
    gitLab.acceptedPassword = "5iveL!fe";
    gitLab.projects = ImmutableList.of(new ProjectNode("root/proj", true));
    gitLab.probeValidTrueWithError = true;
    mockWebServer.setDispatcher(gitLab);

    Cve202697229Detector detector =
        new Cve202697229Detector(fakeUtcClock, httpClient, /* enableSelfRegistration= */ false);
    TargetInfo targetInfo = TargetInfo.newBuilder().addNetworkEndpoints(forIp(LOOPBACK_IP)).build();

    DetectionReportList reports = detector.detect(targetInfo, ImmutableList.of(httpService()));

    assertThat(reports.getDetectionReportsList()).isEmpty();
  }

  @Test
  public void detect_whenGraphQlDataIsNull_doesNotReport() {
    FakeGitLabDispatcher gitLab = new FakeGitLabDispatcher();
    gitLab.acceptedUsername = "root";
    gitLab.acceptedPassword = "5iveL!fe";
    gitLab.projectsRawBody = "{\"data\":null}";
    mockWebServer.setDispatcher(gitLab);

    Cve202697229Detector detector =
        new Cve202697229Detector(fakeUtcClock, httpClient, /* enableSelfRegistration= */ false);
    TargetInfo targetInfo = TargetInfo.newBuilder().addNetworkEndpoints(forIp(LOOPBACK_IP)).build();

    DetectionReportList reports = detector.detect(targetInfo, ImmutableList.of(httpService()));

    assertThat(reports.getDetectionReportsList()).isEmpty();
  }

  @Test
  public void detect_whenBenignCiLintJobsIsNotArray_doesNotReport() {
    FakeGitLabDispatcher gitLab = new FakeGitLabDispatcher();
    gitLab.acceptedUsername = "root";
    gitLab.acceptedPassword = "5iveL!fe";
    gitLab.projects = ImmutableList.of(new ProjectNode("root/proj", true));
    gitLab.benignCiLintRawBody = "{\"valid\":true,\"errors\":[],\"jobs\":\"not-an-array\"}";
    mockWebServer.setDispatcher(gitLab);

    Cve202697229Detector detector =
        new Cve202697229Detector(fakeUtcClock, httpClient, /* enableSelfRegistration= */ false);
    TargetInfo targetInfo = TargetInfo.newBuilder().addNetworkEndpoints(forIp(LOOPBACK_IP)).build();

    DetectionReportList reports = detector.detect(targetInfo, ImmutableList.of(httpService()));

    assertThat(reports.getDetectionReportsList()).isEmpty();
  }

  @Test
  public void detect_whenSignUpUsesLegacyUserFieldName_doesNotSubmitMismatchedRegistrationForm() {
    FakeGitLabDispatcher gitLab = new FakeGitLabDispatcher();
    gitLab.allowSelfRegistration = true;
    gitLab.legacySignUpFieldName = true;
    mockWebServer.setDispatcher(gitLab);

    Cve202697229Detector detector =
        new Cve202697229Detector(fakeUtcClock, httpClient, /* enableSelfRegistration= */ true);
    TargetInfo targetInfo = TargetInfo.newBuilder().addNetworkEndpoints(forIp(LOOPBACK_IP)).build();

    DetectionReportList reports = detector.detect(targetInfo, ImmutableList.of(httpService()));

    assertThat(reports.getDetectionReportsList()).isEmpty();
    assertThat(gitLab.registeredUsers).isEmpty();
  }

  @Test
  public void detect_whenSignUpPostDisconnects_abortsRegistrationSafely() {
    FakeGitLabDispatcher gitLab = new FakeGitLabDispatcher();
    gitLab.allowSelfRegistration = true;
    gitLab.disconnectOnSignUpPost = true;
    mockWebServer.setDispatcher(gitLab);

    Cve202697229Detector detector =
        new Cve202697229Detector(fakeUtcClock, httpClient, /* enableSelfRegistration= */ true);
    TargetInfo targetInfo = TargetInfo.newBuilder().addNetworkEndpoints(forIp(LOOPBACK_IP)).build();

    assertThat(
            detector.detect(targetInfo, ImmutableList.of(httpService())).getDetectionReportsList())
        .isEmpty();
    assertThat(gitLab.registeredUsers).isEmpty();
  }

  @Test
  public void detect_whenOverflowProbeValidFieldIsMissingOrNonBoolean_doesNotReport() {
    TargetInfo targetInfo = TargetInfo.newBuilder().addNetworkEndpoints(forIp(LOOPBACK_IP)).build();
    for (String probeBody :
        ImmutableList.of(
            "{\"errors\":[\"" + VULNERABLE_CI_LINT_ERROR + "\"],\"jobs\":[]}",
            "{\"valid\":\"false\",\"errors\":[\"" + VULNERABLE_CI_LINT_ERROR + "\"],\"jobs\":[]}",
            "{\"valid\":{\"nested\":false},\"errors\":[\""
                + VULNERABLE_CI_LINT_ERROR
                + "\"],\"jobs\":[]}")) {
      FakeGitLabDispatcher gitLab = new FakeGitLabDispatcher();
      gitLab.acceptedUsername = "root";
      gitLab.acceptedPassword = "5iveL!fe";
      gitLab.projects = ImmutableList.of(new ProjectNode("root/proj", true));
      gitLab.overflowProbeRawBody = probeBody;
      mockWebServer.setDispatcher(gitLab);

      Cve202697229Detector detector =
          new Cve202697229Detector(fakeUtcClock, httpClient, /* enableSelfRegistration= */ false);
      assertThat(
              detector
                  .detect(targetInfo, ImmutableList.of(httpService()))
                  .getDetectionReportsList())
          .isEmpty();
    }
  }

  @Test
  public void detect_whenGraphQlProjectFullPathIsNull_skipsProjectSafely() {
    FakeGitLabDispatcher gitLab = new FakeGitLabDispatcher();
    gitLab.acceptedUsername = "root";
    gitLab.acceptedPassword = "5iveL!fe";
    gitLab.projectsRawBody =
        "{\"data\":{\"projects\":{\"nodes\":[{\"fullPath\":null,"
            + "\"userPermissions\":{\"createPipeline\":true}}]}}}";
    mockWebServer.setDispatcher(gitLab);

    Cve202697229Detector detector =
        new Cve202697229Detector(fakeUtcClock, httpClient, /* enableSelfRegistration= */ false);
    TargetInfo targetInfo = TargetInfo.newBuilder().addNetworkEndpoints(forIp(LOOPBACK_IP)).build();

    DetectionReportList reports = detector.detect(targetInfo, ImmutableList.of(httpService()));

    assertThat(reports.getDetectionReportsList()).isEmpty();
  }

  @Test
  public void detect_whenBenignCiLintValidIsFalseWithExpectedJob_doesNotReport() {
    FakeGitLabDispatcher gitLab = new FakeGitLabDispatcher();
    gitLab.acceptedUsername = "root";
    gitLab.acceptedPassword = "5iveL!fe";
    gitLab.projects = ImmutableList.of(new ProjectNode("root/proj", true));
    gitLab.benignCiLintRawBody =
        "{\"valid\":false,\"errors\":[],\"jobs\":[{\"name\":\"tsunami_check\"}]}";
    mockWebServer.setDispatcher(gitLab);

    Cve202697229Detector detector =
        new Cve202697229Detector(fakeUtcClock, httpClient, /* enableSelfRegistration= */ false);
    TargetInfo targetInfo = TargetInfo.newBuilder().addNetworkEndpoints(forIp(LOOPBACK_IP)).build();

    DetectionReportList reports = detector.detect(targetInfo, ImmutableList.of(httpService()));

    assertThat(reports.getDetectionReportsList()).isEmpty();
  }

  @Test
  public void detect_whenCreateProjectReturnsOkFormRerender_doesNotRunCiLintOrDelete() {
    FakeGitLabDispatcher gitLab = new FakeGitLabDispatcher();
    gitLab.allowSelfRegistration = true;
    gitLab.createProjectStatus = HttpStatus.OK.code();
    mockWebServer.setDispatcher(gitLab);

    Cve202697229Detector detector =
        new Cve202697229Detector(fakeUtcClock, httpClient, /* enableSelfRegistration= */ true);
    TargetInfo targetInfo = TargetInfo.newBuilder().addNetworkEndpoints(forIp(LOOPBACK_IP)).build();

    DetectionReportList reports = detector.detect(targetInfo, ImmutableList.of(httpService()));

    assertThat(reports.getDetectionReportsList()).isEmpty();
    assertThat(gitLab.ciLintPayloads).isEmpty();
    assertThat(gitLab.deletedProjects).isEmpty();
    assertThat(gitLab.deletedUsers).hasSize(1);
  }

  @Test
  public void detect_whenCreateProjectRedirectsToUnexpectedLocation_doesNotRunCiLintOrDelete() {
    FakeGitLabDispatcher gitLab = new FakeGitLabDispatcher();
    gitLab.allowSelfRegistration = true;
    gitLab.createProjectRedirectLocation = "/projects/new";
    mockWebServer.setDispatcher(gitLab);

    Cve202697229Detector detector =
        new Cve202697229Detector(fakeUtcClock, httpClient, /* enableSelfRegistration= */ true);
    TargetInfo targetInfo = TargetInfo.newBuilder().addNetworkEndpoints(forIp(LOOPBACK_IP)).build();

    DetectionReportList reports = detector.detect(targetInfo, ImmutableList.of(httpService()));

    assertThat(reports.getDetectionReportsList()).isEmpty();
    assertThat(gitLab.ciLintPayloads).isEmpty();
    assertThat(gitLab.deletedProjects).isEmpty();
    assertThat(gitLab.deletedUsers).hasSize(1);
  }

  @Test
  public void detect_whenCreateProjectReturnsSeeOtherToNewProject_detectsAndCleansUp() {
    FakeGitLabDispatcher gitLab = new FakeGitLabDispatcher();
    gitLab.allowSelfRegistration = true;
    gitLab.createProjectStatus = HttpStatus.SEE_OTHER.code();
    mockWebServer.setDispatcher(gitLab);

    Cve202697229Detector detector =
        new Cve202697229Detector(fakeUtcClock, httpClient, /* enableSelfRegistration= */ true);
    TargetInfo targetInfo = TargetInfo.newBuilder().addNetworkEndpoints(forIp(LOOPBACK_IP)).build();

    DetectionReportList reports = detector.detect(targetInfo, ImmutableList.of(httpService()));

    assertThat(reports.getDetectionReportsList()).hasSize(1);
    assertThat(gitLab.deletedProjects).isEqualTo(gitLab.createdProjects);
    assertThat(gitLab.deletedUsers).isEqualTo(gitLab.registeredUsers);
  }

  @Test
  public void detect_whenBenignCiLintOmitsErrorsField_doesNotReport() {
    FakeGitLabDispatcher gitLab = new FakeGitLabDispatcher();
    gitLab.acceptedUsername = "root";
    gitLab.acceptedPassword = "5iveL!fe";
    gitLab.projects = ImmutableList.of(new ProjectNode("root/proj", true));
    gitLab.benignCiLintRawBody = "{\"valid\":true,\"jobs\":[{\"name\":\"tsunami_check\"}]}";
    mockWebServer.setDispatcher(gitLab);

    Cve202697229Detector detector =
        new Cve202697229Detector(fakeUtcClock, httpClient, /* enableSelfRegistration= */ false);
    TargetInfo targetInfo = TargetInfo.newBuilder().addNetworkEndpoints(forIp(LOOPBACK_IP)).build();

    DetectionReportList reports = detector.detect(targetInfo, ImmutableList.of(httpService()));

    assertThat(reports.getDetectionReportsList()).isEmpty();
    assertThat(gitLab.ciLintPayloads).hasSize(1);
  }

  @Test
  public void detect_whenBenignCiLintHasNonEmptyErrors_doesNotReport() {
    FakeGitLabDispatcher gitLab = new FakeGitLabDispatcher();
    gitLab.acceptedUsername = "root";
    gitLab.acceptedPassword = "5iveL!fe";
    gitLab.projects = ImmutableList.of(new ProjectNode("root/proj", true));
    gitLab.benignCiLintRawBody =
        "{\"valid\":true,\"errors\":[\"unexpected warning\"],"
            + "\"jobs\":[{\"name\":\"tsunami_check\"}]}";
    mockWebServer.setDispatcher(gitLab);

    Cve202697229Detector detector =
        new Cve202697229Detector(fakeUtcClock, httpClient, /* enableSelfRegistration= */ false);
    TargetInfo targetInfo = TargetInfo.newBuilder().addNetworkEndpoints(forIp(LOOPBACK_IP)).build();

    DetectionReportList reports = detector.detect(targetInfo, ImmutableList.of(httpService()));

    assertThat(reports.getDetectionReportsList()).isEmpty();
    assertThat(gitLab.ciLintPayloads).hasSize(1);
  }

  @Test
  public void detect_whenOverflowProbeReturnsServerError_doesNotReport() {
    FakeGitLabDispatcher gitLab = new FakeGitLabDispatcher();
    gitLab.acceptedUsername = "root";
    gitLab.acceptedPassword = "5iveL!fe";
    gitLab.projects = ImmutableList.of(new ProjectNode("root/proj", true));
    gitLab.overflowProbeStatus = HttpStatus.INTERNAL_SERVER_ERROR.code();
    mockWebServer.setDispatcher(gitLab);

    Cve202697229Detector detector =
        new Cve202697229Detector(fakeUtcClock, httpClient, /* enableSelfRegistration= */ false);
    TargetInfo targetInfo = TargetInfo.newBuilder().addNetworkEndpoints(forIp(LOOPBACK_IP)).build();

    DetectionReportList reports = detector.detect(targetInfo, ImmutableList.of(httpService()));

    assertThat(reports.getDetectionReportsList()).isEmpty();
    assertThat(gitLab.ciLintPayloads).hasSize(2);
  }

  @Test
  public void detect_whenOverflowProbeReturnsMalformedJson_doesNotReport() {
    FakeGitLabDispatcher gitLab = new FakeGitLabDispatcher();
    gitLab.acceptedUsername = "root";
    gitLab.acceptedPassword = "5iveL!fe";
    gitLab.projects = ImmutableList.of(new ProjectNode("root/proj", true));
    gitLab.overflowProbeRawBody = "<html>502 Bad Gateway</html>";
    mockWebServer.setDispatcher(gitLab);

    Cve202697229Detector detector =
        new Cve202697229Detector(fakeUtcClock, httpClient, /* enableSelfRegistration= */ false);
    TargetInfo targetInfo = TargetInfo.newBuilder().addNetworkEndpoints(forIp(LOOPBACK_IP)).build();

    DetectionReportList reports = detector.detect(targetInfo, ImmutableList.of(httpService()));

    assertThat(reports.getDetectionReportsList()).isEmpty();
    assertThat(gitLab.ciLintPayloads).hasSize(2);
  }

  @Test
  public void detect_whenCleanupEndpointsReturnHttpErrors_stillReportsFindingWithoutThrowing() {
    FakeGitLabDispatcher gitLab = new FakeGitLabDispatcher();
    gitLab.allowSelfRegistration = true;
    gitLab.deleteProjectStatus = HttpStatus.FORBIDDEN.code();
    gitLab.deleteUserStatus = HttpStatus.UNPROCESSABLE_ENTITY.code();
    mockWebServer.setDispatcher(gitLab);

    Cve202697229Detector detector =
        new Cve202697229Detector(fakeUtcClock, httpClient, /* enableSelfRegistration= */ true);
    TargetInfo targetInfo = TargetInfo.newBuilder().addNetworkEndpoints(forIp(LOOPBACK_IP)).build();

    DetectionReportList reports = detector.detect(targetInfo, ImmutableList.of(httpService()));

    assertThat(reports.getDetectionReportsList()).hasSize(1);
    assertThat(gitLab.deletedProjects).isEqualTo(gitLab.createdProjects);
    assertThat(gitLab.deletedUsers).isEqualTo(gitLab.registeredUsers);
  }

  @Test
  public void detect_whenAccountPageRedirectsDuringCleanup_stillReportsFindingWithoutThrowing() {
    FakeGitLabDispatcher gitLab = new FakeGitLabDispatcher();
    gitLab.allowSelfRegistration = true;
    gitLab.accountPageStatus = HttpStatus.FOUND.code();
    mockWebServer.setDispatcher(gitLab);

    Cve202697229Detector detector =
        new Cve202697229Detector(fakeUtcClock, httpClient, /* enableSelfRegistration= */ true);
    TargetInfo targetInfo = TargetInfo.newBuilder().addNetworkEndpoints(forIp(LOOPBACK_IP)).build();

    DetectionReportList reports = detector.detect(targetInfo, ImmutableList.of(httpService()));

    assertThat(reports.getDetectionReportsList()).hasSize(1);
    assertThat(gitLab.deletedUsers).isEmpty();
  }

  private NetworkService httpService() {
    return NetworkService.newBuilder()
        .setNetworkEndpoint(forIpAndPort(LOOPBACK_IP, mockWebServer.getPort()))
        .setTransportProtocol(TransportProtocol.TCP)
        .setServiceName("http")
        .build();
  }

  private static DetectionReport expectedReport(
      TargetInfo targetInfo,
      NetworkService service,
      String rootUrl,
      String projectPath,
      String authMode) {
    String detail =
        String.format(
            "Verified GitLab CVE-2026-97229 Onigmo 32-bit quantifier length overflow on"
                + " %s/%s/-/ci/lint (mode=%s): %s",
            rootUrl, projectPath, authMode, SANITIZED_VULNERABLE_CI_LINT_ERROR);
    return DetectionReport.newBuilder()
        .setTargetInfo(targetInfo)
        .setNetworkService(service)
        .setDetectionTimestamp(Timestamps.fromMillis(FIXED_INSTANT.toEpochMilli()))
        .setDetectionStatus(DetectionStatus.VULNERABILITY_VERIFIED)
        .setVulnerability(
            Vulnerability.newBuilder()
                .setMainId(
                    VulnerabilityId.newBuilder()
                        .setPublisher(Cve202697229Detector.VULNERABILITY_REPORT_PUBLISHER)
                        .setValue(Cve202697229Detector.VULNERABILITY_REPORT_ID))
                .addRelatedId(
                    VulnerabilityId.newBuilder().setPublisher("CVE").setValue("CVE-2026-97229"))
                .setSeverity(Severity.CRITICAL)
                .setTitle(Cve202697229Detector.VULNERABILITY_REPORT_TITLE)
                .setDescription(Cve202697229Detector.VULN_DESCRIPTION)
                .setRecommendation(Cve202697229Detector.VULN_RECOMMENDATION)
                .addAdditionalDetails(
                    AdditionalDetail.newBuilder()
                        .setDescription(
                            "Differential CI Lint Onigmo Regex Compilation Verification")
                        .setTextData(TextData.newBuilder().setText(detail))))
        .build();
  }

  private interface GitLabConfigurer {
    void configure(FakeGitLabDispatcher dispatcher);
  }

  private static Dispatcher createNegativeGitLab(GitLabConfigurer configurer) {
    FakeGitLabDispatcher d = new FakeGitLabDispatcher();
    d.acceptedUsername = "root";
    d.acceptedPassword = "5iveL!fe";
    d.projects = ImmutableList.of(new ProjectNode("root/proj", true));
    configurer.configure(d);
    return d;
  }

  private record ProjectNode(String fullPath, boolean createPipeline) {}

  private static final class FakeGitLabDispatcher extends Dispatcher {
    String subpathPrefix = "";
    int signInGetStatus = HttpStatus.OK.code();
    int failSignInGetOnCall = 0;
    int omitSignInCsrfOnCall = 0;
    String customSignInBody = "";
    String customDashboardCsrf = "";
    String customVulnerableError = "";
    boolean omitSignInCsrf = false;
    boolean omitSignUpForm = false;
    boolean omitSignUpCsrf = false;
    boolean omitDashboardCsrf = false;
    boolean omitAccountToken = false;
    boolean cookieOnlyMarker = false;
    String customCookieName = "_gitlab_session";
    boolean metaContentFirst = false;
    boolean reversedInputAttrs = false;
    String acceptedUsername = "";
    String acceptedPassword = "";
    int loginPostStatus = HttpStatus.FOUND.code();
    boolean omitLoginLocation = false;
    String loginRedirectLocation = "";
    int dashboardStatus = HttpStatus.OK.code();
    String projectsRawBody = "";
    String currentUserRawBody = "";
    ImmutableList<ProjectNode> projects = ImmutableList.of();
    boolean allowSelfRegistration = false;
    int signUpGetStatus = HttpStatus.OK.code();
    boolean legacySignUpFieldName = false;
    boolean disconnectOnSignUpPost = false;
    String signUpRedirectLocation = "";
    String namespaceGid = "gid://gitlab/Namespaces::UserNamespace/42";
    String namespaceFullPath = "gluser";
    int createProjectStatus = HttpStatus.FOUND.code();
    String createProjectRedirectLocation = "";
    int accountPageStatus = HttpStatus.OK.code();
    int deleteProjectStatus = HttpStatus.FOUND.code();
    int deleteUserStatus = HttpStatus.SEE_OTHER.code();
    int ciLintStatus = HttpStatus.OK.code();
    int overflowProbeStatus = HttpStatus.OK.code();
    String ciLintContentType = "application/json; charset=utf-8";
    String benignCiLintRawBody = "";
    String overflowProbeRawBody = "";
    boolean patchedOnigmo = false;
    boolean unrelatedProbeError = false;
    boolean probeValidTrueWithError = false;

    final AtomicInteger signInGetCount = new AtomicInteger();
    final List<String> requestedPaths = Collections.synchronizedList(new ArrayList<>());
    final List<String> loginAttempts = Collections.synchronizedList(new ArrayList<>());
    final List<String> submittedSignInTokens = Collections.synchronizedList(new ArrayList<>());
    final List<String> registeredUsers = Collections.synchronizedList(new ArrayList<>());
    final List<String> registeredPasswords = Collections.synchronizedList(new ArrayList<>());
    final List<String> deletedUsers = Collections.synchronizedList(new ArrayList<>());
    final List<String> deletedPasswords = Collections.synchronizedList(new ArrayList<>());
    final List<String> createdProjects = Collections.synchronizedList(new ArrayList<>());
    final List<String> deletedProjects = Collections.synchronizedList(new ArrayList<>());
    final List<String> ciLintPayloads = Collections.synchronizedList(new ArrayList<>());

    @Override
    public MockResponse dispatch(RecordedRequest request) {
      String rawPath = request.getRequestUrl() != null ? request.getRequestUrl().encodedPath() : "";
      requestedPaths.add(rawPath);
      if (!subpathPrefix.isEmpty()
          && !rawPath.startsWith(subpathPrefix + "/")
          && !rawPath.equals(subpathPrefix)) {
        return new MockResponse().setResponseCode(HttpStatus.NOT_FOUND.code());
      }
      String relPath = rawPath.substring(subpathPrefix.length());
      if (relPath.isEmpty()) {
        relPath = "/";
      }

      String method = request.getMethod() != null ? request.getMethod() : "GET";
      String body = request.getBody().readUtf8();

      String metaTag =
          metaContentFirst
              ? "<meta content=\"meta-csrf-tok\" name=\"csrf-token\">"
              : "<meta name=\"csrf-token\" content=\"meta-csrf-tok\">";
      String formInput =
          reversedInputAttrs
              ? "<input type=\"hidden\" value=\"form-csrf-tok\" name=\"authenticity_token\">"
              : "<input type=\"hidden\" name=\"authenticity_token\" value=\"form-csrf-tok\""
                  + " autocomplete=\"off\">";

      if (method.equals("GET") && relPath.equals("/users/sign_in")) {
        int callNum = signInGetCount.incrementAndGet();
        if (failSignInGetOnCall == callNum) {
          return new MockResponse().setResponseCode(HttpStatus.SERVICE_UNAVAILABLE.code());
        }
        if (!customSignInBody.isEmpty()) {
          return new MockResponse()
              .setResponseCode(signInGetStatus)
              .addHeader("Set-Cookie", customCookieName + "=anon; Path=/; HttpOnly")
              .setBody(customSignInBody);
        }
        if (omitSignInCsrf || omitSignInCsrfOnCall == callNum) {
          return new MockResponse()
              .setResponseCode(signInGetStatus)
              .addHeader("Set-Cookie", customCookieName + "=anon; Path=/; HttpOnly")
              .setBody("<html><body data-page=\"sessions:new\">Sign in</body></html>");
        }
        String markers = cookieOnlyMarker ? "" : "data-page=\"sessions:new\"";
        String form =
            "<form action=\""
                + subpathPrefix
                + "/users/sign_in\" method=\"post\">"
                + formInput
                + "</form>";
        String html =
            reversedInputAttrs
                ? "<html><body " + markers + ">" + form + "</body></html>"
                : "<html><head>"
                    + metaTag
                    + "</head><body "
                    + markers
                    + ">"
                    + form
                    + "</body></html>";
        return new MockResponse()
            .setResponseCode(signInGetStatus)
            .addHeader("Set-Cookie", customCookieName + "=anon; Path=/; HttpOnly")
            .setBody(html);
      }

      if (method.equals("POST") && relPath.equals("/users/sign_in")) {
        Map<String, String> form = parseForm(body);
        String user = form.getOrDefault("user[login]", "");
        String pass = form.getOrDefault("user[password]", "");
        String tok = form.getOrDefault("authenticity_token", "");
        loginAttempts.add(user + ":" + pass);
        submittedSignInTokens.add(tok);

        if (tok.isEmpty()
            || acceptedUsername.isEmpty()
            || !user.equals(acceptedUsername)
            || !pass.equals(acceptedPassword)) {
          String loc =
              loginRedirectLocation.isEmpty()
                  ? subpathPrefix + "/users/sign_in"
                  : loginRedirectLocation;
          MockResponse r = new MockResponse().setResponseCode(loginPostStatus);
          if (!omitLoginLocation) {
            r.addHeader("Location", loc);
          }
          return r;
        }
        String loc = loginRedirectLocation.isEmpty() ? subpathPrefix + "/" : loginRedirectLocation;
        MockResponse r =
            new MockResponse()
                .setResponseCode(loginPostStatus)
                .addHeader(
                    "Set-Cookie", customCookieName + "=" + SESSION_TOKEN + "; Path=/; HttpOnly");
        if (!omitLoginLocation) {
          r.addHeader("Location", loc);
        }
        return r;
      }

      if (method.equals("GET") && relPath.equals("/users/sign_up")) {
        if (!allowSelfRegistration) {
          return new MockResponse().setResponseCode(HttpStatus.NOT_FOUND.code());
        }
        if (omitSignUpForm) {
          return new MockResponse()
              .setResponseCode(HttpStatus.OK.code())
              .setBody("<html><head>" + metaTag + "</head><body>Sign-up is disabled</body></html>");
        }
        if (omitSignUpCsrf) {
          return new MockResponse()
              .setResponseCode(HttpStatus.OK.code())
              .setBody(
                  "<html><form action=\"/users\"><input"
                      + " name=\"new_user[username]\"></form></html>");
        }
        String signUpUserField = legacySignUpFieldName ? "user[username]" : "new_user[username]";
        return new MockResponse()
            .setResponseCode(signUpGetStatus)
            .addHeader("Set-Cookie", customCookieName + "=signup; Path=/; HttpOnly")
            .setBody(
                "<html><head>"
                    + metaTag
                    + "</head><body><form action=\""
                    + subpathPrefix
                    + "/users\" method=\"post\">"
                    + formInput
                    + "<input name=\""
                    + signUpUserField
                    + "\"></form></body></html>");
      }

      if (method.equals("POST") && relPath.equals("/users")) {
        Map<String, String> form = parseForm(body);
        if (Objects.equals(form.get("_method"), "delete")) {
          String delUser = form.getOrDefault("username", "");
          String delPassword = form.getOrDefault("password", "");
          if (!form.getOrDefault("authenticity_token", "").isEmpty()
              && !delUser.isEmpty()
              && !delPassword.isEmpty()) {
            deletedUsers.add(delUser);
            deletedPasswords.add(delPassword);
          }
          return new MockResponse()
              .setResponseCode(deleteUserStatus)
              .addHeader("Location", subpathPrefix + "/users/sign_in");
        }
        if (!allowSelfRegistration) {
          return new MockResponse().setResponseCode(HttpStatus.FORBIDDEN.code());
        }
        if (disconnectOnSignUpPost) {
          return new MockResponse().setSocketPolicy(SocketPolicy.DISCONNECT_AT_START);
        }
        String tok = form.getOrDefault("authenticity_token", "");
        String firstName = form.getOrDefault("new_user[first_name]", "");
        String lastName = form.getOrDefault("new_user[last_name]", "");
        String username = form.getOrDefault("new_user[username]", "");
        String email = form.getOrDefault("new_user[email]", "");
        String password = form.getOrDefault("new_user[password]", "");
        if (tok.isEmpty()
            || firstName.isEmpty()
            || lastName.isEmpty()
            || username.isEmpty()
            || !email.endsWith("@example.invalid")
            || password.isEmpty()) {
          return new MockResponse().setResponseCode(HttpStatus.UNPROCESSABLE_ENTITY.code());
        }
        registeredUsers.add(username);
        registeredPasswords.add(password);
        String loc =
            signUpRedirectLocation.isEmpty()
                ? subpathPrefix + "/users/sign_up/welcome"
                : signUpRedirectLocation;
        return new MockResponse()
            .setResponseCode(HttpStatus.SEE_OTHER.code())
            .addHeader("Set-Cookie", customCookieName + "=" + SESSION_TOKEN + "; Path=/; HttpOnly")
            .addHeader("Location", loc);
      }

      if (method.equals("GET") && relPath.equals("/-/profile/account")) {
        if (accountPageStatus != HttpStatus.OK.code()) {
          return new MockResponse()
              .setResponseCode(accountPageStatus)
              .addHeader("Location", subpathPrefix + "/users/sign_in");
        }
        if (omitAccountToken) {
          return new MockResponse()
              .setResponseCode(HttpStatus.OK.code())
              .setBody("<html>Account</html>");
        }
        return new MockResponse()
            .setResponseCode(HttpStatus.OK.code())
            .setBody(
                "<html><body><form action=\""
                    + subpathPrefix
                    + "/users\" method=\"post\">"
                    + formInput
                    + "</form></body></html>");
      }

      if (method.equals("GET") && relPath.equals("/dashboard/projects")) {
        String cookieHdr = request.getHeader("Cookie");
        if (cookieHdr == null || !cookieHdr.contains(customCookieName + "=" + SESSION_TOKEN)) {
          return new MockResponse()
              .setResponseCode(HttpStatus.FOUND.code())
              .addHeader("Location", subpathPrefix + "/users/sign_in");
        }
        if (omitDashboardCsrf) {
          return new MockResponse()
              .setResponseCode(dashboardStatus)
              .setBody("<html>Projects</html>");
        }
        String dashMetaTag =
            customDashboardCsrf.isEmpty()
                ? metaTag
                : "<meta name=\"csrf-token\" content=\"" + customDashboardCsrf + "\">";
        return new MockResponse()
            .setResponseCode(dashboardStatus)
            .setBody("<html><head>" + dashMetaTag + "</head><body>Projects</body></html>");
      }

      if (method.equals("POST") && relPath.equals("/api/graphql")) {
        String csrf = request.getHeader("X-CSRF-Token");
        if (isNullOrEmpty(csrf)) {
          return new MockResponse().setResponseCode(HttpStatus.FORBIDDEN.code());
        }
        if (body.contains("currentUser")) {
          String cuBody =
              currentUserRawBody.isEmpty()
                  ? "{\"data\":{\"currentUser\":{\"username\":\"gluser\",\"namespace\":{\"id\":\""
                      + namespaceGid
                      + "\",\"fullPath\":\""
                      + namespaceFullPath
                      + "\"}}}}"
                  : currentUserRawBody;
          return new MockResponse()
              .setResponseCode(HttpStatus.OK.code())
              .addHeader("Content-Type", "application/json")
              .setBody(cuBody);
        }
        if (!projectsRawBody.isEmpty()) {
          return new MockResponse()
              .setResponseCode(HttpStatus.OK.code())
              .addHeader("Content-Type", "application/json")
              .setBody(projectsRawBody);
        }
        StringBuilder nodesJson = new StringBuilder();
        for (int i = 0; i < projects.size(); i++) {
          if (i > 0) {
            nodesJson.append(',');
          }
          ProjectNode p = projects.get(i);
          JsonObject nodeObj = new JsonObject();
          nodeObj.addProperty("fullPath", p.fullPath());
          JsonObject perms = new JsonObject();
          perms.addProperty("createPipeline", p.createPipeline());
          nodeObj.add("userPermissions", perms);
          nodesJson.append(nodeObj);
        }
        return new MockResponse()
            .setResponseCode(HttpStatus.OK.code())
            .addHeader("Content-Type", "application/json")
            .setBody("{\"data\":{\"projects\":{\"nodes\":[" + nodesJson + "]}}}");
      }

      if (method.equals("GET") && relPath.equals("/projects/new")) {
        return new MockResponse()
            .setResponseCode(HttpStatus.OK.code())
            .setBody(
                "<html><head>"
                    + metaTag
                    + "</head><body><form action=\""
                    + subpathPrefix
                    + "/projects\" method=\"post\">"
                    + formInput
                    + "</form></body></html>");
      }

      if (method.equals("POST") && relPath.equals("/projects")) {
        Map<String, String> form = parseForm(body);
        String wantNsId = namespaceGid.substring(namespaceGid.lastIndexOf('/') + 1);
        String tok = form.getOrDefault("authenticity_token", "");
        String projName = form.getOrDefault("project[name]", "");
        String projPath = form.getOrDefault("project[path]", "");
        if (!Objects.equals(tok, "form-csrf-tok")
            || projName.isEmpty()
            || projPath.isEmpty()
            || !Objects.equals(form.get("project[namespace_id]"), wantNsId)
            || !Objects.equals(form.get("project[visibility_level]"), "0")
            || !Objects.equals(form.get("project[initialize_with_readme]"), "false")) {
          return new MockResponse().setResponseCode(HttpStatus.UNPROCESSABLE_ENTITY.code());
        }
        if (createProjectStatus == HttpStatus.FOUND.code()
            || createProjectStatus == HttpStatus.SEE_OTHER.code()) {
          String fullPath = namespaceFullPath + "/" + projPath;
          String loc =
              createProjectRedirectLocation.isEmpty()
                  ? subpathPrefix + "/" + fullPath
                  : createProjectRedirectLocation;
          createdProjects.add(fullPath);
          return new MockResponse()
              .setResponseCode(createProjectStatus)
              .addHeader("Location", loc);
        }
        return new MockResponse().setResponseCode(createProjectStatus);
      }

      if (method.equals("POST") && relPath.endsWith("/-/ci/lint")) {
        String content;
        try {
          JsonObject parsed = JsonParser.parseString(body).getAsJsonObject();
          JsonElement dryRunEl = parsed.get("dry_run");
          if (dryRunEl == null
              || !dryRunEl.isJsonPrimitive()
              || !dryRunEl.getAsJsonPrimitive().isBoolean()
              || dryRunEl.getAsBoolean()) {
            return new MockResponse().setResponseCode(HttpStatus.BAD_REQUEST.code());
          }
          content = parsed.get("content").getAsString();
        } catch (RuntimeException e) {
          return new MockResponse().setResponseCode(HttpStatus.BAD_REQUEST.code());
        }
        ciLintPayloads.add(content);

        if (content.equals(Cve202697229Detector.BENIGN_CI_YAML)) {
          String respBody =
              benignCiLintRawBody.isEmpty()
                  ? "{\"valid\":true,\"errors\":[],\"jobs\":[{\"name\":\"tsunami_check\"}]}"
                  : benignCiLintRawBody;
          return new MockResponse()
              .setResponseCode(ciLintStatus)
              .addHeader("Content-Type", ciLintContentType)
              .setBody(respBody);
        }
        int probeStatus =
            overflowProbeStatus != HttpStatus.OK.code() ? overflowProbeStatus : ciLintStatus;
        if (patchedOnigmo) {
          return new MockResponse()
              .setResponseCode(probeStatus)
              .addHeader("Content-Type", ciLintContentType)
              .setBody("{\"valid\":true,\"errors\":[],\"jobs\":[{\"name\":\"tsunami_check\"}]}");
        }
        if (!overflowProbeRawBody.isEmpty()) {
          return new MockResponse()
              .setResponseCode(probeStatus)
              .addHeader("Content-Type", ciLintContentType)
              .setBody(overflowProbeRawBody);
        }
        if (unrelatedProbeError) {
          return new MockResponse()
              .setResponseCode(probeStatus)
              .addHeader("Content-Type", ciLintContentType)
              .setBody(
                  "{\"valid\":false,\"errors\":[\"jobs:tsunami_check:rules:rule:exists:regexp is"
                      + " invalid: invalid perl operator: (?~\",\"other undefined error"
                      + " code\"],\"jobs\":[]}");
        }
        JsonObject errResp = new JsonObject();
        errResp.addProperty("valid", probeValidTrueWithError);
        JsonArray errs = new JsonArray();
        errs.add(
            customVulnerableError.isEmpty() ? VULNERABLE_CI_LINT_ERROR : customVulnerableError);
        errResp.add("errors", errs);
        errResp.add("jobs", new JsonArray());
        return new MockResponse()
            .setResponseCode(probeStatus)
            .addHeader("Content-Type", ciLintContentType)
            .setBody(errResp.toString());
      }

      if (method.equals("POST")) {
        Map<String, String> form = parseForm(body);
        if (Objects.equals(form.get("_method"), "delete")
            && !form.getOrDefault("authenticity_token", "").isEmpty()) {
          deletedProjects.add(relPath.startsWith("/") ? relPath.substring(1) : relPath);
          return new MockResponse().setResponseCode(deleteProjectStatus);
        }
      }

      return new MockResponse().setResponseCode(HttpStatus.NOT_FOUND.code());
    }

    private static Map<String, String> parseForm(String encoded) {
      Map<String, String> map = new LinkedHashMap<>();
      if (encoded.isEmpty()) {
        return map;
      }
      for (String pair : Splitter.on('&').split(encoded)) {
        int eq = pair.indexOf('=');
        if (eq > 0) {
          map.put(
              URLDecoder.decode(pair.substring(0, eq), UTF_8),
              URLDecoder.decode(pair.substring(eq + 1), UTF_8));
        }
      }
      return map;
    }
  }
}
