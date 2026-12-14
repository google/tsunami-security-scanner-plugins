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
package com.google.tsunami.plugins.detectors.rce.cve2026110264;

import static com.google.common.truth.Truth.assertThat;
import static com.google.common.truth.extensions.proto.ProtoTruth.assertThat;
import static com.google.tsunami.common.data.NetworkEndpointUtils.forHostnameAndPort;
import static java.nio.charset.StandardCharsets.UTF_8;

import com.google.common.collect.ImmutableList;
import com.google.inject.Guice;
import com.google.protobuf.util.Timestamps;
import com.google.tsunami.common.net.http.HttpClientModule;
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
import java.util.List;
import java.util.Objects;
import javax.inject.Inject;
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

/** Unit tests for {@link Cve2026110264Detector}. */
@RunWith(JUnit4.class)
public final class Cve2026110264DetectorTest {
  private static final String SIGN_IN_HTML =
      "<html><head><meta name=\"csrf-token\" content=\"test-csrf-token-123\" /></head>"
          + "<body>GitLab</body></html>";
  private static final String VULNERABLE_PREVIEW_HTML =
      "<div class=\"file-content md\"><h1 id=\"user-content-tsunami_verified-headingend\">"
          + "TSUNAMI_VERIFIED HeadingEnd<a class=\"anchor\""
          + " href=\"#tsunami_verified-headingend\"></a></h1></div>";

  private final FakeUtcClock fakeUtcClock =
      FakeUtcClock.create().setNow(Instant.parse("2026-01-01T00:00:00.00Z"));

  @Inject private Cve2026110264Detector detector;

  private MockWebServer mockWebServer;

  @Before
  public void setUp() throws IOException {
    mockWebServer = new MockWebServer();
    mockWebServer.start();
    Guice.createInjector(
            new FakeUtcClockModule(fakeUtcClock),
            new HttpClientModule.Builder().build(),
            new Cve2026110264DetectorBootstrapModule())
        .injectMembers(this);
  }

  @After
  public void tearDown() throws IOException {
    mockWebServer.shutdown();
  }

  @Test
  public void getAdvisories_returnsExpectedVulnerabilityMetadata() {
    ImmutableList<Vulnerability> advisories = detector.getAdvisories();
    assertThat(advisories).hasSize(1);
    Vulnerability advisory = advisories.get(0);
    assertThat(advisory.getMainId())
        .isEqualTo(
            VulnerabilityId.newBuilder()
                .setPublisher("GOOGLE")
                .setValue("CVE-2026-110264")
                .build());
    assertThat(advisory.getRelatedIdList())
        .containsExactly(
            VulnerabilityId.newBuilder().setPublisher("CVE").setValue("CVE-2026-110264").build());
    assertThat(advisory.getSeverity()).isEqualTo(Severity.CRITICAL);
    assertThat(advisory.getTitle())
        .isEqualTo(
            "GitLab CE/EE & Onigmo Regular Expression Range Repeat 16-bit Integer Overflow RCE"
                + " (CVE-2026-110264)");
    assertThat(advisory.getDescription()).contains("CVE-2026-110264");
    assertThat(advisory.getRecommendation()).contains("18.11.13");
    assertThat(advisory.getRecommendation()).contains("19.0.10");
    assertThat(advisory.getRecommendation()).contains("19.1.9");
    assertThat(advisory.getRecommendation()).contains("19.2.9");
    assertThat(advisory.getRecommendation()).contains("19.3.6");
    assertThat(advisory.getRecommendation()).contains("19.4.3");
    assertThat(advisory.getRecommendation()).contains("19.5.1");
  }

  @Test
  public void detect_whenVulnerableViaApiProject_reportsVulnerability() {
    mockWebServer.setDispatcher(
        new Dispatcher() {
          @Override
          public MockResponse dispatch(RecordedRequest request) {
            String path = request.getPath();
            if (Objects.equals(path, "/users/sign_in")) {
              return new MockResponse()
                  .setResponseCode(200)
                  .addHeader("Set-Cookie", "_gitlab_session=sess123; Path=/; HttpOnly")
                  .addHeader("Set-Cookie", "gitlab_canary=true")
                  .addHeader("Set-Cookie", " ; Path=/")
                  .setBody(SIGN_IN_HTML);
            }
            if (Objects.equals(path, "/api/v4/projects?simple=true&per_page=5")) {
              return new MockResponse()
                  .setResponseCode(200)
                  .setBody(
                      "[123, {\"path_with_namespace\": \"\"}, {\"path_with_namespace\":"
                          + " \"../traversal/proj\"}, {\"path_with_namespace\": \"root/p1\","
                          + " \"default_branch\": \"main\"}, {\"path_with_namespace\": \"root/p2\","
                          + " \"default_branch\": \"main\"}, {\"path_with_namespace\": \"root/p3\","
                          + " \"default_branch\": \"main\"}, {\"path_with_namespace\": \"root/p4\","
                          + " \"default_branch\": \"main\"}, {\"path_with_namespace\":"
                          + " \"root/org-preview-target\", \"default_branch\": \"release#1\"},"
                          + " {\"path_with_namespace\": \"root/p6\", \"default_branch\":"
                          + " \"main\"}]");
            }
            if (Objects.equals(
                path,
                "/root/org-preview-target/-/preview/release%231/README.org?file_path=README.org")) {
              String accept = request.getHeader("Accept");
              String csrf = request.getHeader("X-CSRF-Token");
              String xhr = request.getHeader("X-Requested-With");
              String cookie = request.getHeader("Cookie");
              String contentType = request.getHeader("Content-Type");
              String rawBody = request.getBody().readUtf8();
              String decoded = URLDecoder.decode(rawBody, UTF_8);
              if (!Objects.equals(request.getMethod(), "POST")
                  || !Objects.equals(accept, "text/html")
                  || !Objects.equals(csrf, "test-csrf-token-123")
                  || !Objects.equals(xhr, "XMLHttpRequest")
                  || !Objects.equals(cookie, "_gitlab_session=sess123; gitlab_canary=true")
                  || contentType == null
                  || !contentType.startsWith("application/x-www-form-urlencoded")
                  || !decoded.startsWith("content=#+TODO: .+:|")
                  || !decoded.endsWith(":TSUNAMI_VERIFIED HeadingEnd\n")
                  || countOccurrences(decoded, "a{,9}") != 32768 * 2) {
                return new MockResponse().setResponseCode(406);
              }
              return new MockResponse().setResponseCode(200).setBody(VULNERABLE_PREVIEW_HTML);
            }
            return new MockResponse().setResponseCode(404);
          }
        });

    NetworkService service = createWebService();
    TargetInfo targetInfo =
        TargetInfo.newBuilder().addNetworkEndpoints(service.getNetworkEndpoint()).build();

    DetectionReportList detectionReports = detector.detect(targetInfo, ImmutableList.of(service));

    String expectedVerifiedUrl =
        String.format(
            "http://%s:%d/root/org-preview-target/-/preview/release%%231/README.org?file_path=README.org",
            mockWebServer.getHostName(), mockWebServer.getPort());
    assertThat(detectionReports.getDetectionReportsList())
        .containsExactly(
            DetectionReport.newBuilder()
                .setTargetInfo(targetInfo)
                .setNetworkService(service)
                .setDetectionTimestamp(Timestamps.fromMillis(fakeUtcClock.instant().toEpochMilli()))
                .setDetectionStatus(DetectionStatus.VULNERABILITY_VERIFIED)
                .setVulnerability(
                    Vulnerability.newBuilder()
                        .setMainId(
                            VulnerabilityId.newBuilder()
                                .setPublisher("GOOGLE")
                                .setValue("CVE-2026-110264"))
                        .addRelatedId(
                            VulnerabilityId.newBuilder()
                                .setPublisher("CVE")
                                .setValue("CVE-2026-110264"))
                        .setSeverity(Severity.CRITICAL)
                        .setTitle(
                            "GitLab CE/EE & Onigmo Regular Expression Range Repeat 16-bit Integer"
                                + " Overflow RCE (CVE-2026-110264)")
                        .setDescription(
                            "The target GitLab instance is vulnerable to CVE-2026-110264. When"
                                + " rendering or previewing an Org-mode (.org) document, org-ruby"
                                + " (<= 0.9.12) interpolates user-defined #+TODO: keywords directly"
                                + " into Regexp.new(\"^#{@keyword}\\\\s*\") in"
                                + " Orgmode::Headline#parse_keywords without Regexp.escape. In"
                                + " Ruby's Onigmo regular expression engine prior to the"
                                + " CVE-2026-110264 fix, compile_range_repeat_node increments"
                                + " reg->num_repeat and truncates the repeat index to a signed"
                                + " 16-bit MemNumType (short, max 32,767) without checking for"
                                + " 16-bit signed integer overflow. Supplying 32,768 range-repeat"
                                + " quantifiers overflows the repeat index negative, enabling"
                                + " out-of-bounds memory indexing before repeat_stk in match_at"
                                + " and remote code execution.")
                        .setRecommendation(
                            "Upgrade GitLab CE/EE to version 18.11.13, 19.0.10, 19.1.9, 19.2.9,"
                                + " 19.3.6, 19.4.3, 19.5.1, or later, which rejects regular"
                                + " expressions when (MemNumType)reg->num_repeat <= 0 with"
                                + " ONIGERR_TOO_MANY_RANGE_REPEAT and escapes #+TODO: keywords in"
                                + " org-ruby.")
                        .addAdditionalDetails(
                            AdditionalDetail.newBuilder()
                                .setTextData(
                                    TextData.newBuilder()
                                        .setText(
                                            String.format(
                                                "Verified CVE-2026-110264 on %s via Org-mode"
                                                    + " #+TODO: 32,768-quantifier range-repeat"
                                                    + " MemNumType overflow.",
                                                expectedVerifiedUrl)))))
                .build());
  }

  @Test
  public void detect_whenApiProjectLacksDefaultBranch_fallsBackToMainAndDetects() {
    List<String> requestedPaths = new ArrayList<>();
    mockWebServer.setDispatcher(
        new Dispatcher() {
          @Override
          public MockResponse dispatch(RecordedRequest request) {
            String path = request.getPath();
            requestedPaths.add(path);
            if (Objects.equals(path, "/users/sign_in")) {
              return new MockResponse().setResponseCode(200).setBody(SIGN_IN_HTML);
            }
            if (Objects.equals(path, "/api/v4/projects?simple=true&per_page=5")) {
              return new MockResponse()
                  .setResponseCode(200)
                  .setBody(
                      "[{}, {\"path_with_namespace\": \"group/omitted-branch\"},"
                          + " {\"path_with_namespace\": \"group/dot-branch\","
                          + " \"default_branch\": \"..\"},"
                          + " {\"path_with_namespace\": \"group/single-dot-branch\","
                          + " \"default_branch\": \".\"},"
                          + " {\"path_with_namespace\": \"group/ctrl-branch\","
                          + " \"default_branch\": \"bad\\u0007branch\"},"
                          + " {\"path_with_namespace\": \"group/no-branch\","
                          + " \"default_branch\": null}]");
            }
            if (Objects.equals(
                path, "/group/no-branch/-/preview/main/README.org?file_path=README.org")) {
              if (request.getHeader("Cookie") != null) {
                return new MockResponse().setResponseCode(400);
              }
              return new MockResponse().setResponseCode(200).setBody(VULNERABLE_PREVIEW_HTML);
            }
            return new MockResponse().setResponseCode(404);
          }
        });

    NetworkService service = createWebService();
    TargetInfo targetInfo =
        TargetInfo.newBuilder().addNetworkEndpoints(service.getNetworkEndpoint()).build();

    DetectionReportList detectionReports = detector.detect(targetInfo, ImmutableList.of(service));
    assertThat(detectionReports.getDetectionReportsList()).hasSize(1);
    assertThat(requestedPaths)
        .containsAtLeast(
            "/group/omitted-branch/-/preview/main/README.org?file_path=README.org",
            "/group/dot-branch/-/preview/main/README.org?file_path=README.org",
            "/group/single-dot-branch/-/preview/main/README.org?file_path=README.org",
            "/group/ctrl-branch/-/preview/main/README.org?file_path=README.org",
            "/group/no-branch/-/preview/main/README.org?file_path=README.org");
  }

  @Test
  public void detect_whenApiReturnsEmpty_fallsBackToExploreProjectsAndDetects() {
    mockWebServer.setDispatcher(
        new Dispatcher() {
          @Override
          public MockResponse dispatch(RecordedRequest request) {
            String path = request.getPath();
            if (Objects.equals(path, "/users/sign_in")) {
              return new MockResponse().setResponseCode(200).setBody(SIGN_IN_HTML);
            }
            if (Objects.equals(path, "/api/v4/projects?simple=true&per_page=5")) {
              return new MockResponse().setResponseCode(200).setBody("{}");
            }
            if (Objects.equals(path, "/explore/projects")) {
              return new MockResponse()
                  .setResponseCode(200)
                  .setBody(
                      "<html>"
                          + "<a href=\"/explore/not-a-project\"></a>"
                          + "<a class=\"project\"></a>"
                          + "<a class=\"project\" href=\"/explore/../invalid\"></a>"
                          + "<a class=\"project\" href=\"/explore/p1\"></a>"
                          + "<a class=\"project\" href=\"/explore/p1\"></a>"
                          + "<a class=\"project\" href=\"/explore/p2\"></a>"
                          + "<a class=\"project\" href=\"/explore/p3\"></a>"
                          + "<a class=\"project\" href=\"/explore/p4\"></a>"
                          + "<a class=\"project\" href=\"/explore/subteam/p5\"></a>"
                          + "<a class=\"project\" href=\"/explore/p6\"></a>"
                          + "</html>");
            }
            if (Objects.equals(
                path, "/explore/subteam/p5/-/preview/main/README.org?file_path=README.org")) {
              return new MockResponse().setResponseCode(200).setBody(VULNERABLE_PREVIEW_HTML);
            }
            if (Objects.equals(
                path, "/explore/p6/-/preview/main/README.org?file_path=README.org")) {
              return new MockResponse().setResponseCode(200).setBody(VULNERABLE_PREVIEW_HTML);
            }
            return new MockResponse().setResponseCode(500);
          }
        });

    NetworkService service = createWebService();
    TargetInfo targetInfo =
        TargetInfo.newBuilder().addNetworkEndpoints(service.getNetworkEndpoint()).build();

    DetectionReportList detectionReports = detector.detect(targetInfo, ImmutableList.of(service));
    assertThat(detectionReports.getDetectionReportsList()).hasSize(1);
    assertThat(
            detectionReports
                .getDetectionReports(0)
                .getVulnerability()
                .getAdditionalDetails(0)
                .getTextData()
                .getText())
        .contains("/explore/subteam/p5/-/preview/main/README.org");
  }

  @Test
  public void detect_whenPatchedOnigmoReturns500_reportsNothing() {
    mockWebServer.setDispatcher(
        new Dispatcher() {
          @Override
          public MockResponse dispatch(RecordedRequest request) {
            String path = request.getPath();
            if (Objects.equals(path, "/users/sign_in")) {
              return new MockResponse().setResponseCode(200).setBody(SIGN_IN_HTML);
            }
            if (Objects.equals(path, "/api/v4/projects?simple=true&per_page=5")) {
              return new MockResponse()
                  .setResponseCode(200)
                  .setBody(
                      "[{\"path_with_namespace\": \"root/org-preview-target\","
                          + " \"default_branch\": \"main\"}]");
            }
            return new MockResponse().setResponseCode(500).setBody(VULNERABLE_PREVIEW_HTML);
          }
        });

    NetworkService service = createWebService();
    TargetInfo targetInfo =
        TargetInfo.newBuilder().addNetworkEndpoints(service.getNetworkEndpoint()).build();

    assertThat(detector.detect(targetInfo, ImmutableList.of(service)).getDetectionReportsList())
        .isEmpty();
  }

  @Test
  public void detect_whenPatchedOrgRubyEscapesKeyword_reportsNothing() {
    mockWebServer.setDispatcher(
        new Dispatcher() {
          @Override
          public MockResponse dispatch(RecordedRequest request) {
            String path = request.getPath();
            if (Objects.equals(path, "/users/sign_in")) {
              return new MockResponse().setResponseCode(200).setBody(SIGN_IN_HTML);
            }
            if (Objects.equals(path, "/api/v4/projects?simple=true&per_page=5")) {
              return new MockResponse()
                  .setResponseCode(200)
                  .setBody(
                      "[{\"path_with_namespace\": \"root/org-preview-target\","
                          + " \"default_branch\": \"main\"}]");
            }
            return new MockResponse()
                .setResponseCode(200)
                .setBody("<div class=\"file-content md\"><h1>HeadingEnd</h1></div>");
          }
        });

    NetworkService service = createWebService();
    TargetInfo targetInfo =
        TargetInfo.newBuilder().addNetworkEndpoints(service.getNetworkEndpoint()).build();

    assertThat(detector.detect(targetInfo, ImmutableList.of(service)).getDetectionReportsList())
        .isEmpty();
  }

  @Test
  public void detect_whenEchoServerReflectsQuantifiers_reportsNothing() {
    mockWebServer.setDispatcher(
        new Dispatcher() {
          @Override
          public MockResponse dispatch(RecordedRequest request) {
            String path = request.getPath();
            if (Objects.equals(path, "/users/sign_in")) {
              return new MockResponse().setResponseCode(200).setBody(SIGN_IN_HTML);
            }
            if (Objects.equals(path, "/api/v4/projects?simple=true&per_page=5")) {
              return new MockResponse()
                  .setResponseCode(200)
                  .setBody(
                      "[{\"path_with_namespace\": \"root/org-preview-target\","
                          + " \"default_branch\": \"main\"}]");
            }
            return new MockResponse()
                .setResponseCode(200)
                .setBody("<h1>TSUNAMI_VERIFIED HeadingEnd a{,9}</h1>");
          }
        });

    NetworkService service = createWebService();
    TargetInfo targetInfo =
        TargetInfo.newBuilder().addNetworkEndpoints(service.getNetworkEndpoint()).build();

    assertThat(detector.detect(targetInfo, ImmutableList.of(service)).getDetectionReportsList())
        .isEmpty();
  }

  @Test
  public void detect_whenOnlySixthProjectIsVulnerable_enforcesMaxDiscoveredProjectsCap() {
    mockWebServer.setDispatcher(
        new Dispatcher() {
          @Override
          public MockResponse dispatch(RecordedRequest request) {
            String path = request.getPath();
            if (Objects.equals(path, "/users/sign_in")) {
              return new MockResponse().setResponseCode(200).setBody(SIGN_IN_HTML);
            }
            if (Objects.equals(path, "/api/v4/projects?simple=true&per_page=5")) {
              return new MockResponse()
                  .setResponseCode(200)
                  .setBody(
                      "[{\"path_with_namespace\": \"root/p1\", \"default_branch\": \"main\"},"
                          + " {\"path_with_namespace\": \"root/p2\", \"default_branch\": \"main\"},"
                          + " {\"path_with_namespace\": \"root/p3\", \"default_branch\": \"main\"},"
                          + " {\"path_with_namespace\": \"root/p4\", \"default_branch\": \"main\"},"
                          + " {\"path_with_namespace\": \"root/p5\", \"default_branch\": \"main\"},"
                          + " {\"path_with_namespace\": \"root/p6\", \"default_branch\":"
                          + " \"main\"}]");
            }
            if (Objects.equals(path, "/root/p6/-/preview/main/README.org?file_path=README.org")) {
              return new MockResponse().setResponseCode(200).setBody(VULNERABLE_PREVIEW_HTML);
            }
            return new MockResponse().setResponseCode(404);
          }
        });

    NetworkService service = createWebService();
    TargetInfo targetInfo =
        TargetInfo.newBuilder().addNetworkEndpoints(service.getNetworkEndpoint()).build();

    assertThat(detector.detect(targetInfo, ImmutableList.of(service)).getDetectionReportsList())
        .isEmpty();
  }

  @Test
  public void detect_whenOnlySixthExploreProjectIsVulnerable_enforcesMaxDiscoveredProjectsCap() {
    mockWebServer.setDispatcher(
        new Dispatcher() {
          @Override
          public MockResponse dispatch(RecordedRequest request) {
            String path = request.getPath();
            if (Objects.equals(path, "/users/sign_in")) {
              return new MockResponse().setResponseCode(200).setBody(SIGN_IN_HTML);
            }
            if (Objects.equals(path, "/api/v4/projects?simple=true&per_page=5")) {
              return new MockResponse().setResponseCode(200).setBody("[]");
            }
            if (Objects.equals(path, "/explore/projects")) {
              return new MockResponse()
                  .setResponseCode(200)
                  .setBody(
                      "<html>"
                          + "<a class=\"project\" href=\"/explore/p1\"></a>"
                          + "<a class=\"project\" href=\"/explore/p2\"></a>"
                          + "<a class=\"project\" href=\"/explore/p3\"></a>"
                          + "<a class=\"project\" href=\"/explore/p4\"></a>"
                          + "<a class=\"project\" href=\"/explore/p5\"></a>"
                          + "<a class=\"project\" href=\"/explore/p6\"></a>"
                          + "</html>");
            }
            if (Objects.equals(
                path, "/explore/p6/-/preview/main/README.org?file_path=README.org")) {
              return new MockResponse().setResponseCode(200).setBody(VULNERABLE_PREVIEW_HTML);
            }
            return new MockResponse().setResponseCode(404);
          }
        });

    NetworkService service = createWebService();
    TargetInfo targetInfo =
        TargetInfo.newBuilder().addNetworkEndpoints(service.getNetworkEndpoint()).build();

    assertThat(detector.detect(targetInfo, ImmutableList.of(service)).getDetectionReportsList())
        .isEmpty();
  }

  @Test
  public void detect_whenCsrfTokenContainsNonPrintableAscii_reportsNothing() {
    mockWebServer.enqueue(
        new MockResponse()
            .setResponseCode(200)
            .setBody(
                "<html><head><meta name=\"csrf-token\" content=\"bad\u0007token\""
                    + " /></head></html>"));

    NetworkService service = createWebService();
    TargetInfo targetInfo =
        TargetInfo.newBuilder().addNetworkEndpoints(service.getNetworkEndpoint()).build();

    assertThat(detector.detect(targetInfo, ImmutableList.of(service)).getDetectionReportsList())
        .isEmpty();
  }

  @Test
  public void detect_whenSetCookieContainsNonAsciiHeaderBytes_reportsNothing() {
    mockWebServer.setDispatcher(
        new Dispatcher() {
          @Override
          public MockResponse dispatch(RecordedRequest request) {
            String path = request.getPath();
            if (Objects.equals(path, "/users/sign_in")) {
              return new MockResponse()
                  .setResponseCode(200)
                  .addHeaderLenient("Set-Cookie", "_gitlab_session=caf\u00e9; Path=/")
                  .setBody(SIGN_IN_HTML);
            }
            if (Objects.equals(path, "/api/v4/projects?simple=true&per_page=5")) {
              return new MockResponse()
                  .setResponseCode(200)
                  .setBody(
                      "[{\"path_with_namespace\": \"root/org-preview-target\","
                          + " \"default_branch\": \"main\"}]");
            }
            return new MockResponse().setResponseCode(200).setBody(VULNERABLE_PREVIEW_HTML);
          }
        });

    NetworkService service = createWebService();
    TargetInfo targetInfo =
        TargetInfo.newBuilder().addNetworkEndpoints(service.getNetworkEndpoint()).build();

    assertThat(detector.detect(targetInfo, ImmutableList.of(service)).getDetectionReportsList())
        .isEmpty();
  }

  @Test
  public void detect_whenHostedUnderNonRootApplicationRoot_stripsPrefixAndRejectsSingleSegment() {
    mockWebServer.setDispatcher(
        new Dispatcher() {
          @Override
          public MockResponse dispatch(RecordedRequest request) {
            String path = request.getPath();
            if (Objects.equals(path, "/gitlab/users/sign_in")) {
              return new MockResponse().setResponseCode(200).setBody(SIGN_IN_HTML);
            }
            if (Objects.equals(path, "/gitlab/api/v4/projects?simple=true&per_page=5")) {
              return new MockResponse().setResponseCode(200).setBody("[]");
            }
            if (Objects.equals(path, "/gitlab/explore/projects")) {
              return new MockResponse()
                  .setResponseCode(200)
                  .setBody(
                      "<html>"
                          + "<a class=\"project\" href=\"/gitlab/single\"></a>"
                          + "<a class=\"project\" href=\"/other/sub/unprefixed\"></a>"
                          + "<a class=\"project\" href=\"/gitlab/group/subproj\"></a>"
                          + "</html>");
            }
            if (Objects.equals(
                    path, "/gitlab/ub/unprefixed/-/preview/main/README.org?file_path=README.org")
                || Objects.equals(
                    path, "/gitlab/group/subproj/-/preview/main/README.org?file_path=README.org")) {
              return new MockResponse().setResponseCode(200).setBody(VULNERABLE_PREVIEW_HTML);
            }
            return new MockResponse().setResponseCode(404);
          }
        });

    NetworkService service =
        createWebService().toBuilder()
            .setServiceContext(
                ServiceContext.newBuilder()
                    .setWebServiceContext(
                        WebServiceContext.newBuilder().setApplicationRoot("/gitlab")))
            .build();
    TargetInfo targetInfo =
        TargetInfo.newBuilder().addNetworkEndpoints(service.getNetworkEndpoint()).build();

    DetectionReportList detectionReports = detector.detect(targetInfo, ImmutableList.of(service));
    assertThat(detectionReports.getDetectionReportsList()).hasSize(1);
    assertThat(
            detectionReports
                .getDetectionReports(0)
                .getVulnerability()
                .getAdditionalDetails(0)
                .getTextData()
                .getText())
        .contains("/gitlab/group/subproj/-/preview/main/README.org");
  }

  @Test
  public void detect_whenPreviewRedirectsToSignInPage_reportsNothing() {
    mockWebServer.setDispatcher(
        new Dispatcher() {
          @Override
          public MockResponse dispatch(RecordedRequest request) {
            String path = request.getPath();
            if (Objects.equals(path, "/users/sign_in")) {
              return new MockResponse().setResponseCode(200).setBody(SIGN_IN_HTML);
            }
            if (Objects.equals(path, "/api/v4/projects?simple=true&per_page=5")) {
              return new MockResponse()
                  .setResponseCode(200)
                  .setBody(
                      "[{\"path_with_namespace\": \"root/private-target\","
                          + " \"default_branch\": \"main\"}]");
            }
            if (Objects.equals(
                path, "/root/private-target/-/preview/main/README.org?file_path=README.org")) {
              return new MockResponse()
                  .setResponseCode(302)
                  .addHeader("Location", "/users/sign_in");
            }
            return new MockResponse().setResponseCode(404);
          }
        });

    NetworkService service = createWebService();
    TargetInfo targetInfo =
        TargetInfo.newBuilder().addNetworkEndpoints(service.getNetworkEndpoint()).build();

    assertThat(detector.detect(targetInfo, ImmutableList.of(service)).getDetectionReportsList())
        .isEmpty();
  }

  @Test
  public void detect_whenPreviewLacksH1Tag_reportsNothing() {
    mockWebServer.setDispatcher(
        new Dispatcher() {
          @Override
          public MockResponse dispatch(RecordedRequest request) {
            String path = request.getPath();
            if (Objects.equals(path, "/users/sign_in")) {
              return new MockResponse().setResponseCode(200).setBody(SIGN_IN_HTML);
            }
            if (Objects.equals(path, "/api/v4/projects?simple=true&per_page=5")) {
              return new MockResponse()
                  .setResponseCode(200)
                  .setBody(
                      "[{\"path_with_namespace\": \"root/empty-preview\","
                          + " \"default_branch\": \"main\"},"
                          + " {\"path_with_namespace\": \"root/org-preview-target\","
                          + " \"default_branch\": \"main\"}]");
            }
            if (Objects.equals(
                path, "/root/empty-preview/-/preview/main/README.org?file_path=README.org")) {
              return new MockResponse().setResponseCode(200).setBody("");
            }
            return new MockResponse()
                .setResponseCode(200)
                .setBody("<div>TSUNAMI_VERIFIED HeadingEnd</div>");
          }
        });

    NetworkService service = createWebService();
    TargetInfo targetInfo =
        TargetInfo.newBuilder().addNetworkEndpoints(service.getNetworkEndpoint()).build();

    assertThat(detector.detect(targetInfo, ImmutableList.of(service)).getDetectionReportsList())
        .isEmpty();
  }

  @Test
  public void detect_whenSignInReturnsNon200_reportsNothing() {
    mockWebServer.enqueue(new MockResponse().setResponseCode(403).setBody(SIGN_IN_HTML));
    mockWebServer.enqueue(
        new MockResponse()
            .setResponseCode(200)
            .setBody("[{\"path_with_namespace\": \"root/p\", \"default_branch\": \"main\"}]"));
    mockWebServer.enqueue(new MockResponse().setResponseCode(200).setBody(VULNERABLE_PREVIEW_HTML));

    NetworkService service = createWebService();
    TargetInfo targetInfo =
        TargetInfo.newBuilder().addNetworkEndpoints(service.getNetworkEndpoint()).build();

    assertThat(detector.detect(targetInfo, ImmutableList.of(service)).getDetectionReportsList())
        .isEmpty();
    assertThat(mockWebServer.getRequestCount()).isEqualTo(1);
  }

  @Test
  public void detect_whenSignInLacksCsrfToken_reportsNothing() {
    mockWebServer.enqueue(new MockResponse().setResponseCode(200).setBody(""));
    mockWebServer.enqueue(new MockResponse().setResponseCode(200).setBody("<html>No CSRF</html>"));

    NetworkService service = createWebService();
    TargetInfo targetInfo =
        TargetInfo.newBuilder().addNetworkEndpoints(service.getNetworkEndpoint()).build();

    assertThat(
            detector
                .detect(targetInfo, ImmutableList.of(service, service))
                .getDetectionReportsList())
        .isEmpty();
  }

  @Test
  public void detect_whenApiAndExploreReturnNon200_reportsNothing() {
    mockWebServer.setDispatcher(
        new Dispatcher() {
          @Override
          public MockResponse dispatch(RecordedRequest request) {
            String path = request.getPath();
            if (Objects.equals(path, "/users/sign_in")) {
              return new MockResponse().setResponseCode(200).setBody(SIGN_IN_HTML);
            }
            if (Objects.equals(path, "/api/v4/projects?simple=true&per_page=5")) {
              return new MockResponse()
                  .setResponseCode(403)
                  .setBody("[{\"path_with_namespace\": \"root/p\", \"default_branch\": \"main\"}]");
            }
            if (Objects.equals(path, "/explore/projects")) {
              return new MockResponse()
                  .setResponseCode(403)
                  .setBody("<a class=\"project\" href=\"/root/p\"></a>");
            }
            if (Objects.equals(path, "/root/p/-/preview/main/README.org?file_path=README.org")) {
              return new MockResponse().setResponseCode(200).setBody(VULNERABLE_PREVIEW_HTML);
            }
            return new MockResponse().setResponseCode(404);
          }
        });

    NetworkService service = createWebService();
    TargetInfo targetInfo =
        TargetInfo.newBuilder().addNetworkEndpoints(service.getNetworkEndpoint()).build();

    assertThat(detector.detect(targetInfo, ImmutableList.of(service)).getDetectionReportsList())
        .isEmpty();
  }

  @Test
  public void detect_whenSignInRedirects_doesNotFollowRedirectAndReportsNothing() {
    mockWebServer.setDispatcher(
        new Dispatcher() {
          @Override
          public MockResponse dispatch(RecordedRequest request) {
            String path = request.getPath();
            if (Objects.equals(path, "/users/sign_in")) {
              return new MockResponse()
                  .setResponseCode(302)
                  .addHeader("Location", "/users/sign_in_canonical");
            }
            if (Objects.equals(path, "/users/sign_in_canonical")) {
              return new MockResponse().setResponseCode(200).setBody(SIGN_IN_HTML);
            }
            if (Objects.equals(path, "/api/v4/projects?simple=true&per_page=5")) {
              return new MockResponse()
                  .setResponseCode(200)
                  .setBody(
                      "[{\"path_with_namespace\": \"root/org-preview-target\","
                          + " \"default_branch\": \"main\"}]");
            }
            if (Objects.equals(
                path, "/root/org-preview-target/-/preview/main/README.org?file_path=README.org")) {
              return new MockResponse().setResponseCode(200).setBody(VULNERABLE_PREVIEW_HTML);
            }
            return new MockResponse().setResponseCode(404);
          }
        });

    NetworkService service = createWebService();
    TargetInfo targetInfo =
        TargetInfo.newBuilder().addNetworkEndpoints(service.getNetworkEndpoint()).build();

    assertThat(detector.detect(targetInfo, ImmutableList.of(service)).getDetectionReportsList())
        .isEmpty();
    assertThat(mockWebServer.getRequestCount()).isEqualTo(1);
  }

  @Test
  public void detect_whenApiReturnsInvalidJsonAndExploreIsEmpty_reportsNothing() {
    mockWebServer.enqueue(new MockResponse().setResponseCode(200).setBody(SIGN_IN_HTML));
    mockWebServer.enqueue(new MockResponse().setResponseCode(200).setBody(""));
    mockWebServer.enqueue(new MockResponse().setResponseCode(200).setBody(""));
    mockWebServer.enqueue(new MockResponse().setResponseCode(200).setBody(SIGN_IN_HTML));
    mockWebServer.enqueue(new MockResponse().setResponseCode(200).setBody("[unclosed"));
    mockWebServer.enqueue(new MockResponse().setResponseCode(200).setBody(""));

    NetworkService service = createWebService();
    TargetInfo targetInfo =
        TargetInfo.newBuilder().addNetworkEndpoints(service.getNetworkEndpoint()).build();

    assertThat(
            detector
                .detect(targetInfo, ImmutableList.of(service, service))
                .getDetectionReportsList())
        .isEmpty();
  }

  @Test
  public void detect_whenNonWebService_reportsNothing() {
    NetworkService nonWebService =
        NetworkService.newBuilder()
            .setNetworkEndpoint(
                forHostnameAndPort(mockWebServer.getHostName(), mockWebServer.getPort()))
            .setTransportProtocol(TransportProtocol.TCP)
            .setServiceName("ssh")
            .build();
    TargetInfo targetInfo =
        TargetInfo.newBuilder().addNetworkEndpoints(nonWebService.getNetworkEndpoint()).build();
    assertThat(
            detector.detect(targetInfo, ImmutableList.of(nonWebService)).getDetectionReportsList())
        .isEmpty();
  }

  @Test
  public void detect_whenDiscoveryConnectionsDisconnect_reportsNothing() {
    NetworkService webService = createWebService();
    TargetInfo targetInfo =
        TargetInfo.newBuilder().addNetworkEndpoints(webService.getNetworkEndpoint()).build();
    mockWebServer.enqueue(new MockResponse().setResponseCode(200).setBody(SIGN_IN_HTML));
    mockWebServer.enqueue(new MockResponse().setSocketPolicy(SocketPolicy.DISCONNECT_AT_START));
    mockWebServer.enqueue(new MockResponse().setSocketPolicy(SocketPolicy.DISCONNECT_AT_START));
    assertThat(detector.detect(targetInfo, ImmutableList.of(webService)).getDetectionReportsList())
        .isEmpty();
  }

  @Test
  public void detect_whenPreviewAndSignInConnectionsFail_reportsNothing() throws IOException {
    NetworkService webService = createWebService();
    TargetInfo targetInfo =
        TargetInfo.newBuilder().addNetworkEndpoints(webService.getNetworkEndpoint()).build();
    mockWebServer.enqueue(new MockResponse().setResponseCode(200).setBody(SIGN_IN_HTML));
    mockWebServer.enqueue(
        new MockResponse()
            .setResponseCode(200)
            .setBody("[{\"path_with_namespace\": \"root/p\", \"default_branch\": \"main\"}]"));
    mockWebServer.enqueue(new MockResponse().setSocketPolicy(SocketPolicy.DISCONNECT_AT_START));
    assertThat(detector.detect(targetInfo, ImmutableList.of(webService)).getDetectionReportsList())
        .isEmpty();

    mockWebServer.shutdown();
    assertThat(detector.detect(targetInfo, ImmutableList.of(webService)).getDetectionReportsList())
        .isEmpty();
  }

  @Test(timeout = 5000L)
  public void detect_whenApiBranchHasLongInvalidNameOrDottedVersion_handlesInLinearTime() {
    String longInvalidBranch = "a".repeat(50000) + " ";
    List<String> requestedPaths = new ArrayList<>();
    mockWebServer.setDispatcher(
        new Dispatcher() {
          @Override
          public MockResponse dispatch(RecordedRequest request) {
            String path = request.getPath();
            requestedPaths.add(path);
            if (Objects.equals(path, "/users/sign_in")) {
              return new MockResponse().setResponseCode(200).setBody(SIGN_IN_HTML);
            }
            if (Objects.equals(path, "/api/v4/projects?simple=true&per_page=5")) {
              return new MockResponse()
                  .setResponseCode(200)
                  .setBody(
                      "[{\"path_with_namespace\": \"root/dotdot\", \"default_branch\": \"..\"},"
                          + " {\"path_with_namespace\": \"root/space-end\","
                          + " \"default_branch\": \""
                          + longInvalidBranch
                          + "\"},"
                          + " {\"path_with_namespace\": \"root/dotted-branch\","
                          + " \"default_branch\": \"release.1\"}]");
            }
            if (Objects.equals(
                path, "/root/dotted-branch/-/preview/release.1/README.org?file_path=README.org")) {
              return new MockResponse().setResponseCode(200).setBody(VULNERABLE_PREVIEW_HTML);
            }
            return new MockResponse().setResponseCode(404);
          }
        });

    NetworkService service = createWebService();
    TargetInfo targetInfo =
        TargetInfo.newBuilder().addNetworkEndpoints(service.getNetworkEndpoint()).build();

    DetectionReportList reports = detector.detect(targetInfo, ImmutableList.of(service));
    assertThat(reports.getDetectionReportsList()).hasSize(1);
    assertThat(requestedPaths)
        .containsAtLeast(
            "/root/dotdot/-/preview/main/README.org?file_path=README.org",
            "/root/space-end/-/preview/main/README.org?file_path=README.org");
    assertThat(requestedPaths)
        .doesNotContain("/root/dotdot/-/preview/../README.org?file_path=README.org");
    assertThat(
            reports
                .getDetectionReports(0)
                .getVulnerability()
                .getAdditionalDetails(0)
                .getTextData()
                .getText())
        .contains("/root/dotted-branch/-/preview/release.1/README.org");
  }

  @Test(timeout = 5000L)
  public void detect_whenApiBranchHasLongInvalidName_fallsBackToMainAndDetects() {
    String longInvalidBranch = "a".repeat(50000) + " ";
    mockWebServer.setDispatcher(
        new Dispatcher() {
          @Override
          public MockResponse dispatch(RecordedRequest request) {
            String path = request.getPath();
            if (Objects.equals(path, "/users/sign_in")) {
              return new MockResponse().setResponseCode(200).setBody(SIGN_IN_HTML);
            }
            if (Objects.equals(path, "/api/v4/projects?simple=true&per_page=5")) {
              return new MockResponse()
                  .setResponseCode(200)
                  .setBody(
                      "[{\"path_with_namespace\": \"root/space-end\","
                          + " \"default_branch\": \""
                          + longInvalidBranch
                          + "\"}]");
            }
            if (Objects.equals(
                path, "/root/space-end/-/preview/main/README.org?file_path=README.org")) {
              return new MockResponse().setResponseCode(200).setBody(VULNERABLE_PREVIEW_HTML);
            }
            return new MockResponse().setResponseCode(404);
          }
        });

    NetworkService service = createWebService();
    TargetInfo targetInfo =
        TargetInfo.newBuilder().addNetworkEndpoints(service.getNetworkEndpoint()).build();

    DetectionReportList reports = detector.detect(targetInfo, ImmutableList.of(service));
    assertThat(reports.getDetectionReportsList()).hasSize(1);
    assertThat(
            reports
                .getDetectionReports(0)
                .getVulnerability()
                .getAdditionalDetails(0)
                .getTextData()
                .getText())
        .contains("/root/space-end/-/preview/main/README.org");
  }

  @Test(timeout = 5000L)
  public void detect_whenExploreHtmlHasUnclosedClassAttr_avoidsBacktrackingAndDetects() {
    String exploreBody =
        "<html>"
            + "<a class=\"project "
            + "project ".repeat(20000)
            + ">"
            + "<a class=\"other\" href=\"/root/ignored\"></a>"
            + "<a data-class=\"foo\" class=\"nav-link project\" href=\"/group/subproj\"></a>"
            + "</html>";

    mockWebServer.setDispatcher(
        new Dispatcher() {
          @Override
          public MockResponse dispatch(RecordedRequest request) {
            String path = request.getPath();
            if (Objects.equals(path, "/users/sign_in")) {
              return new MockResponse().setResponseCode(200).setBody(SIGN_IN_HTML);
            }
            if (Objects.equals(path, "/api/v4/projects?simple=true&per_page=5")) {
              return new MockResponse().setResponseCode(200).setBody("[]");
            }
            if (Objects.equals(path, "/explore/projects")) {
              return new MockResponse().setResponseCode(200).setBody(exploreBody);
            }
            if (Objects.equals(
                    path, "/group/subproj/-/preview/main/README.org?file_path=README.org")
                || Objects.equals(
                    path, "/root/ignored/-/preview/main/README.org?file_path=README.org")) {
              return new MockResponse().setResponseCode(200).setBody(VULNERABLE_PREVIEW_HTML);
            }
            return new MockResponse().setResponseCode(404);
          }
        });

    NetworkService service = createWebService();
    TargetInfo targetInfo =
        TargetInfo.newBuilder().addNetworkEndpoints(service.getNetworkEndpoint()).build();

    DetectionReportList exploreReports = detector.detect(targetInfo, ImmutableList.of(service));
    assertThat(exploreReports.getDetectionReportsList()).hasSize(1);
    assertThat(
            exploreReports
                .getDetectionReports(0)
                .getVulnerability()
                .getAdditionalDetails(0)
                .getTextData()
                .getText())
        .contains("/group/subproj/-/preview/main/README.org");
  }

  @Test(timeout = 5000L)
  public void
      detect_whenExploreHtmlHasHyphenatedClassDataHrefDotSegmentsAndDeepPath_filtersSafely() {
    String deepPath = "/explore/" + "seg/".repeat(2500) + "proj";
    String exploreBody =
        "<html>"
            + "<a class=\"project-card\" href=\"/explore/hyphen-ignored\"></a>"
            + "<a class=\"project\" href=\"/explore/./single-dot\"></a>"
            + "<a class=\"project\" href=\"/explore/../double-dot\"></a>"
            + "<a class=\"project\" href=\"/explore/trailing/\"></a>"
            + "<a class=\"project\" href=\"/explore//empty-segment\"></a>"
            + "<a class=\"project\" href=\""
            + deepPath
            + "\"></a>"
            + "<a class=\"project\" data-href=\"/explore/wrong-data-href\""
            + " href=\"/explore/valid-after-data-href\"></a>"
            + "<a class=\"project\"href=\"/explore/no-space-before-href\"></a>"
            + "</html>";
    List<String> requestedPaths = new ArrayList<>();

    mockWebServer.setDispatcher(
        new Dispatcher() {
          @Override
          public MockResponse dispatch(RecordedRequest request) {
            String path = request.getPath();
            requestedPaths.add(path);
            if (Objects.equals(path, "/users/sign_in")) {
              return new MockResponse().setResponseCode(200).setBody(SIGN_IN_HTML);
            }
            if (Objects.equals(path, "/api/v4/projects?simple=true&per_page=5")) {
              return new MockResponse().setResponseCode(200).setBody("[]");
            }
            if (Objects.equals(path, "/explore/projects")) {
              return new MockResponse().setResponseCode(200).setBody(exploreBody);
            }
            if (Objects.equals(
                path,
                "/explore/no-space-before-href/-/preview/main/README.org?file_path=README.org")) {
              return new MockResponse().setResponseCode(200).setBody(VULNERABLE_PREVIEW_HTML);
            }
            return new MockResponse().setResponseCode(404);
          }
        });

    NetworkService service = createWebService();
    TargetInfo targetInfo =
        TargetInfo.newBuilder().addNetworkEndpoints(service.getNetworkEndpoint()).build();

    DetectionReportList reports = detector.detect(targetInfo, ImmutableList.of(service));
    assertThat(reports.getDetectionReportsList()).hasSize(1);
    assertThat(requestedPaths)
        .contains("/explore/valid-after-data-href/-/preview/main/README.org?file_path=README.org");
    assertThat(requestedPaths)
        .doesNotContain("/explore/hyphen-ignored/-/preview/main/README.org?file_path=README.org");
    assertThat(requestedPaths)
        .doesNotContain("/explore/./single-dot/-/preview/main/README.org?file_path=README.org");
    assertThat(requestedPaths)
        .doesNotContain("/explore/../double-dot/-/preview/main/README.org?file_path=README.org");
    assertThat(requestedPaths)
        .doesNotContain("/explore/trailing//-/preview/main/README.org?file_path=README.org");
    assertThat(requestedPaths)
        .doesNotContain("/explore//empty-segment/-/preview/main/README.org?file_path=README.org");
    assertThat(requestedPaths)
        .doesNotContain(deepPath + "/-/preview/main/README.org?file_path=README.org");
    assertThat(requestedPaths)
        .doesNotContain("/explore/wrong-data-href/-/preview/main/README.org?file_path=README.org");
    assertThat(
            reports
                .getDetectionReports(0)
                .getVulnerability()
                .getAdditionalDetails(0)
                .getTextData()
                .getText())
        .contains("/explore/no-space-before-href/-/preview/main/README.org");
  }

  @Test(timeout = 5000L)
  public void detect_whenApiPathExceedsLengthLimitOrHasDeepSegments_filtersWithoutStackOverflow() {
    String deepPath = "group/" + "seg/".repeat(2500) + "proj";
    String overLimitPath = "a".repeat(256) + "/" + "b".repeat(256);
    List<String> requestedPaths = new ArrayList<>();
    mockWebServer.setDispatcher(
        new Dispatcher() {
          @Override
          public MockResponse dispatch(RecordedRequest request) {
            String path = request.getPath();
            requestedPaths.add(path);
            if (Objects.equals(path, "/users/sign_in")) {
              return new MockResponse().setResponseCode(200).setBody(SIGN_IN_HTML);
            }
            if (Objects.equals(path, "/api/v4/projects?simple=true&per_page=5")) {
              return new MockResponse()
                  .setResponseCode(200)
                  .setBody(
                      "[{\"path_with_namespace\": \""
                          + deepPath
                          + "\", \"default_branch\": \"main\"},"
                          + " {\"path_with_namespace\": \""
                          + overLimitPath
                          + "\", \"default_branch\": \"main\"},"
                          + " {\"path_with_namespace\": \"group/./dot\","
                          + " \"default_branch\": \"main\"},"
                          + " {\"path_with_namespace\": \"group/valid\","
                          + " \"default_branch\": \"main\"}]");
            }
            if (Objects.equals(
                path, "/group/valid/-/preview/main/README.org?file_path=README.org")) {
              return new MockResponse().setResponseCode(200).setBody(VULNERABLE_PREVIEW_HTML);
            }
            return new MockResponse().setResponseCode(404);
          }
        });

    NetworkService service = createWebService();
    TargetInfo targetInfo =
        TargetInfo.newBuilder().addNetworkEndpoints(service.getNetworkEndpoint()).build();

    DetectionReportList reports = detector.detect(targetInfo, ImmutableList.of(service));
    assertThat(reports.getDetectionReportsList()).hasSize(1);
    assertThat(requestedPaths)
        .doesNotContain("/" + deepPath + "/-/preview/main/README.org?file_path=README.org");
    assertThat(requestedPaths)
        .doesNotContain("/" + overLimitPath + "/-/preview/main/README.org?file_path=README.org");
    assertThat(requestedPaths)
        .doesNotContain("/group/./dot/-/preview/main/README.org?file_path=README.org");
    assertThat(
            reports
                .getDetectionReports(0)
                .getVulnerability()
                .getAdditionalDetails(0)
                .getTextData()
                .getText())
        .contains("/group/valid/-/preview/main/README.org");
  }

  @Test
  public void detect_whenApiReturnsDeeplyNestedJson_catchesJsonParseExceptionAndReportsNothing() {
    mockWebServer.enqueue(new MockResponse().setResponseCode(200).setBody(SIGN_IN_HTML));
    mockWebServer.enqueue(new MockResponse().setResponseCode(200).setBody("[".repeat(20000)));
    mockWebServer.enqueue(new MockResponse().setResponseCode(200).setBody(""));

    NetworkService service = createWebService();
    TargetInfo targetInfo =
        TargetInfo.newBuilder().addNetworkEndpoints(service.getNetworkEndpoint()).build();

    assertThat(detector.detect(targetInfo, ImmutableList.of(service)).getDetectionReportsList())
        .isEmpty();
  }

  @Test
  public void detect_whenApiReturnsOversizedBody_skipsParsingAndFallsBackToExplore() {
    String oversizedJson =
        "[{\"path_with_namespace\": \"root/oversized\", \"default_branch\": \"main\","
            + " \"padding\": \""
            + "x".repeat(1024 * 1024)
            + "\"}]";
    mockWebServer.setDispatcher(
        new Dispatcher() {
          @Override
          public MockResponse dispatch(RecordedRequest request) {
            String path = request.getPath();
            if (Objects.equals(path, "/users/sign_in")) {
              return new MockResponse().setResponseCode(200).setBody(SIGN_IN_HTML);
            }
            if (Objects.equals(path, "/api/v4/projects?simple=true&per_page=5")) {
              return new MockResponse().setResponseCode(200).setBody(oversizedJson);
            }
            if (Objects.equals(path, "/explore/projects")) {
              return new MockResponse()
                  .setResponseCode(200)
                  .setBody("<a class=\"project\" href=\"/explore/fallback\"></a>");
            }
            if (Objects.equals(
                    path, "/root/oversized/-/preview/main/README.org?file_path=README.org")
                || Objects.equals(
                    path, "/explore/fallback/-/preview/main/README.org?file_path=README.org")) {
              return new MockResponse().setResponseCode(200).setBody(VULNERABLE_PREVIEW_HTML);
            }
            return new MockResponse().setResponseCode(404);
          }
        });

    NetworkService service = createWebService();
    TargetInfo targetInfo =
        TargetInfo.newBuilder().addNetworkEndpoints(service.getNetworkEndpoint()).build();

    DetectionReportList reports = detector.detect(targetInfo, ImmutableList.of(service));
    assertThat(reports.getDetectionReportsList()).hasSize(1);
    assertThat(
            reports
                .getDetectionReports(0)
                .getVulnerability()
                .getAdditionalDetails(0)
                .getTextData()
                .getText())
        .contains("/explore/fallback/-/preview/main/README.org");
  }

  private NetworkService createWebService() {
    return NetworkService.newBuilder()
        .setNetworkEndpoint(
            forHostnameAndPort(mockWebServer.getHostName(), mockWebServer.getPort()))
        .setTransportProtocol(TransportProtocol.TCP)
        .setServiceName("http")
        .build();
  }

  private static int countOccurrences(String text, String sub) {
    int count = 0;
    int idx = 0;
    while ((idx = text.indexOf(sub, idx)) != -1) {
      count++;
      idx += sub.length();
    }
    return count;
  }
}
