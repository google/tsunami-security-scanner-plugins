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
package com.google.tsunami.plugins.detectors.credentials.rabbitmqoauthproxy;

import static com.google.common.truth.Truth.assertThat;
import static com.google.common.truth.extensions.proto.ProtoTruth.assertThat;
import static com.google.tsunami.common.data.NetworkEndpointUtils.forHostname;
import static com.google.tsunami.common.data.NetworkEndpointUtils.forHostnameAndPort;
import static com.google.tsunami.common.data.NetworkEndpointUtils.forIp;
import static com.google.tsunami.common.data.NetworkEndpointUtils.forIpAndPort;
import static com.google.tsunami.common.data.NetworkEndpointUtils.toUriAuthority;
import static java.nio.charset.StandardCharsets.UTF_8;
import static java.util.Objects.requireNonNullElse;

import com.google.common.collect.ImmutableList;
import com.google.gson.JsonObject;
import com.google.inject.Guice;
import com.google.protobuf.util.Timestamps;
import com.google.tsunami.common.net.http.HttpClientModule;
import com.google.tsunami.common.net.http.HttpStatus;
import com.google.tsunami.common.time.testing.FakeUtcClock;
import com.google.tsunami.common.time.testing.FakeUtcClockModule;
import com.google.tsunami.plugins.detectors.credentials.rabbitmqoauthproxy.RabbitMqOAuthProxyAuthBypassDetector.OAuthProxyTarget;
import com.google.tsunami.proto.DetectionReport;
import com.google.tsunami.proto.DetectionReportList;
import com.google.tsunami.proto.DetectionStatus;
import com.google.tsunami.proto.NetworkService;
import com.google.tsunami.proto.ServiceContext;
import com.google.tsunami.proto.Severity;
import com.google.tsunami.proto.TargetInfo;
import com.google.tsunami.proto.TransportProtocol;
import com.google.tsunami.proto.Vulnerability;
import com.google.tsunami.proto.WebServiceContext;
import java.io.IOException;
import java.net.InetAddress;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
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

/** Unit tests for {@link RabbitMqOAuthProxyAuthBypassDetector}. */
@RunWith(JUnit4.class)
public final class RabbitMqOAuthProxyAuthBypassDetectorTest {
  private static final Instant FIXED_NOW = Instant.parse("2026-01-01T00:00:00.00Z");

  private final FakeUtcClock fakeUtcClock = FakeUtcClock.create().setNow(FIXED_NOW);

  @Inject private RabbitMqOAuthProxyAuthBypassDetector detector;

  private MockWebServer mockWebServer;
  private InetAddress loopback;
  private String loopbackIp;

  @Before
  public void setUp() throws IOException {
    loopback = InetAddress.getLoopbackAddress();
    loopbackIp = loopback.getHostAddress();
    mockWebServer = new MockWebServer();
    mockWebServer.start(loopback, 0);

    Guice.createInjector(
            new FakeUtcClockModule(fakeUtcClock),
            new HttpClientModule.Builder().build(),
            new RabbitMqOAuthProxyAuthBypassDetectorBootstrapModule())
        .injectMembers(this);
  }

  @After
  public void tearDown() throws IOException {
    mockWebServer.shutdown();
  }

  private TargetInfo createTargetInfo() {
    return TargetInfo.newBuilder().addNetworkEndpoints(forIp(loopbackIp)).build();
  }

  private NetworkService createWebService(String serviceName, String appRoot) {
    NetworkService.Builder builder =
        NetworkService.newBuilder()
            .setNetworkEndpoint(forIpAndPort(loopbackIp, mockWebServer.getPort()))
            .setTransportProtocol(TransportProtocol.TCP)
            .setServiceName(serviceName);
    if (!appRoot.isEmpty()) {
      builder.setServiceContext(
          ServiceContext.newBuilder()
              .setWebServiceContext(WebServiceContext.newBuilder().setApplicationRoot(appRoot)));
    }
    return builder.build();
  }

  private static String buildTestJwt(JsonObject header, JsonObject claims, byte[] sig) {
    Base64.Encoder enc = Base64.getUrlEncoder().withoutPadding();
    return enc.encodeToString(header.toString().getBytes(UTF_8))
        + "."
        + enc.encodeToString(claims.toString().getBytes(UTF_8))
        + "."
        + enc.encodeToString(sig);
  }

  private static String validTestJwt() {
    JsonObject header = new JsonObject();
    header.addProperty("alg", "RS256");
    header.addProperty("typ", "JWT");

    JsonObject claims = new JsonObject();
    claims.addProperty("iss", "https://idp.example/realms/rabbitmq");
    claims.addProperty("aud", "rabbitmq");
    claims.addProperty("sub", "service-account-rabbitmq-mgmt-client");
    claims.addProperty("client_id", "rabbitmq-mgmt-client");
    claims.addProperty("scope", "rabbitmq.tag:administrator");
    claims.addProperty("exp", 1893456000L);

    byte[] sig = new byte[32];
    Arrays.fill(sig, (byte) 0x42);
    return buildTestJwt(header, claims, sig);
  }

  @Test
  public void getAdvisories_returnsCriticalGhsaAdvisory() {
    ImmutableList<Vulnerability> advisories = detector.getAdvisories();
    assertThat(advisories).hasSize(1);
    assertThat(advisories.get(0).getSeverity()).isEqualTo(Severity.CRITICAL);
    assertThat(advisories.get(0).getMainId().getValue()).isEqualTo("GHSA-cfvg-5q96-8mhm");
  }

  @Test
  public void detect_whenNonWebService_returnsEmpty() {
    NetworkService amqpService =
        NetworkService.newBuilder()
            .setNetworkEndpoint(forIpAndPort(loopbackIp, mockWebServer.getPort()))
            .setTransportProtocol(TransportProtocol.TCP)
            .setServiceName("amqp")
            .build();

    DetectionReportList reports =
        detector.detect(createTargetInfo(), ImmutableList.of(amqpService));

    assertThat(reports.getDetectionReportsList()).isEmpty();
    assertThat(mockWebServer.getRequestCount()).isEqualTo(0);
  }

  @Test
  public void detect_whenVulnerableBrokerMintsJwtAndWhoamiSucceeds_reportsCriticalVulnerability()
      throws InterruptedException {
    String jwt = validTestJwt();
    mockWebServer.setDispatcher(
        new Dispatcher() {
          @Override
          public MockResponse dispatch(RecordedRequest request) {
            String method = requireNonNullElse(request.getMethod(), "");
            String path = requireNonNullElse(request.getPath(), "");
            if (method.equals("GET") && path.equals("/js/oidc-oauth/bootstrap.js")) {
              return new MockResponse()
                  .setResponseCode(HttpStatus.OK.code())
                  .setHeader("Content-Type", "text/javascript; charset=utf-8")
                  .setBody(
                      "import {set_oauth_settings} from './helper.js';"
                          + "set_oauth_settings({\"oauth_enabled\":true,"
                          + "\"oauth_resource_servers\":{\"rabbitmq\":{\"id\":\"rabbitmq\","
                          + "\"use_token_endpoint_proxy\":true}},"
                          + "\"oauth_client_id\":\"rabbitmq-mgmt-client\","
                          + "\"oauth_scopes\":\"openid profile rabbitmq.tag:administrator\"});");
            }
            if (method.equals("POST") && path.equals("/js/oidc-oauth/token-endpoint/rabbitmq")) {
              return new MockResponse()
                  .setResponseCode(HttpStatus.OK.code())
                  .setHeader("Content-Type", "application/json")
                  .setBody("{\"access_token\":\"" + jwt + "\",\"token_type\":\"Bearer\"}");
            }
            if (method.equals("GET") && path.equals("/api/whoami")) {
              String auth = request.getHeader("Authorization");
              if (auth != null && auth.equals("Bearer " + jwt)) {
                return new MockResponse()
                    .setResponseCode(HttpStatus.OK.code())
                    .setHeader("Content-Type", "application/json")
                    .setBody(
                        "{\"name\":\"svc-admin\\n`@\\\"role\","
                            + "\"tags\":[\"administrator\", \"monitoring\\n@x\"]}");
              }
            }
            return new MockResponse()
                .setResponseCode(HttpStatus.NOT_FOUND.code())
                .setHeader("Content-Type", "application/json")
                .setBody("{\"error\":\"not_found\"}");
          }
        });

    NetworkService service = createWebService("radan-http", "");
    DetectionReportList reports = detector.detect(createTargetInfo(), ImmutableList.of(service));

    assertThat(reports.getDetectionReportsList()).hasSize(1);
    DetectionReport report = reports.getDetectionReports(0);
    assertThat(report)
        .comparingExpectedFieldsOnly()
        .isEqualTo(
            DetectionReport.newBuilder()
                .setTargetInfo(createTargetInfo())
                .setNetworkService(service)
                .setDetectionTimestamp(Timestamps.fromMillis(fakeUtcClock.instant().toEpochMilli()))
                .setDetectionStatus(DetectionStatus.VULNERABILITY_VERIFIED)
                .build());
    String detail = report.getVulnerability().getAdditionalDetails(0).getTextData().getText();
    assertThat(detail).contains("resource_server_id=\"rabbitmq\"");
    assertThat(detail).contains("/api/whoami authenticated as \"svc-admin role\"");
    assertThat(detail).contains("with tags=[\"administrator\", \"monitoring x\"]");
    assertThat(detail).doesNotContain(jwt);

    RecordedRequest bootstrapReq = mockWebServer.takeRequest();
    assertThat(bootstrapReq.getPath()).isEqualTo("/js/oidc-oauth/bootstrap.js");
    RecordedRequest tokenReq = mockWebServer.takeRequest();
    assertThat(tokenReq.getBody().readUtf8())
        .isEqualTo("client_id=rabbitmq-mgmt-client&grant_type=client_credentials");
  }

  @Test
  public void detect_whenIdpRequiresExplicitScope_retriesWithFilteredScopesAndReportsVulnerability()
      throws InterruptedException {
    String jwt = validTestJwt();
    mockWebServer.setDispatcher(
        new Dispatcher() {
          @Override
          public MockResponse dispatch(RecordedRequest request) {
            String method = requireNonNullElse(request.getMethod(), "");
            String path = requireNonNullElse(request.getPath(), "");
            // Clone before reading: OkHttp 3 MockWebServer (used by Gradle) shares one Buffer.
            String body = request.getBody().clone().readUtf8();
            if (method.equals("GET") && path.equals("/js/oidc-oauth/bootstrap.js")) {
              return new MockResponse()
                  .setResponseCode(HttpStatus.OK.code())
                  .setHeader("Content-Type", "text/javascript")
                  .setBody(
                      "set_oauth_settings({\"oauth_enabled\":true,"
                          + "\"oauth_client_id\":\"entra-client\","
                          + "\"oauth_scopes\":\"openid profile api://rabbitmq/.default\"});");
            }
            if (method.equals("POST") && path.equals("/js/oidc-oauth/token-endpoint/rabbitmq")) {
              if (!body.contains("scope=")) {
                return new MockResponse()
                    .setResponseCode(HttpStatus.BAD_REQUEST.code())
                    .setHeader("Content-Type", "application/json")
                    .setBody("{\"error\":\"invalid_scope\"}");
              }
              return new MockResponse()
                  .setResponseCode(HttpStatus.OK.code())
                  .setHeader("Content-Type", "application/json")
                  .setBody("{\"access_token\":\"" + jwt + "\",\"token_type\":\"bearer\"}");
            }
            if (method.equals("GET") && path.equals("/api/whoami")) {
              return new MockResponse().setSocketPolicy(SocketPolicy.DISCONNECT_AFTER_REQUEST);
            }
            return new MockResponse()
                .setResponseCode(HttpStatus.NOT_FOUND.code())
                .setHeader("Content-Type", "application/json")
                .setBody("{\"error\":\"not_found\"}");
          }
        });

    DetectionReportList reports =
        detector.detect(createTargetInfo(), ImmutableList.of(createWebService("http", "")));

    assertThat(reports.getDetectionReportsList()).hasSize(1);
    String detail =
        reports
            .getDetectionReports(0)
            .getVulnerability()
            .getAdditionalDetails(0)
            .getTextData()
            .getText();
    assertThat(detail).contains("/api/whoami not confirmed");

    mockWebServer.takeRequest();
    RecordedRequest firstPost = mockWebServer.takeRequest();
    assertThat(firstPost.getBody().readUtf8()).doesNotContain("scope=");
    RecordedRequest secondPost = mockWebServer.takeRequest();
    assertThat(secondPost.getBody().readUtf8()).contains("scope=api%3A%2F%2Frabbitmq%2F.default");
  }

  @Test
  public void detect_whenFirstResourceServerFails_continuesToSecondAndReportsVulnerability() {
    String jwt = validTestJwt();
    AtomicInteger firstServerHits = new AtomicInteger();
    AtomicInteger dotSegmentHits = new AtomicInteger();
    mockWebServer.setDispatcher(
        new Dispatcher() {
          @Override
          public MockResponse dispatch(RecordedRequest request) {
            String method = requireNonNullElse(request.getMethod(), "");
            String path = requireNonNullElse(request.getPath(), "");
            if (method.equals("GET") && path.equals("/js/oidc-oauth/bootstrap.js")) {
              return new MockResponse()
                  .setResponseCode(HttpStatus.OK.code())
                  .setHeader("Content-Type", "text/javascript")
                  .setBody(
                      "set_oauth_settings({\"oauth_enabled\":true,"
                          + "\"oauth_client_id\":\"shared-client\",\"oauth_resource_servers\":{"
                          + "\"00-dot\":{\"id\":\"..\",\"use_token_endpoint_proxy\":true},"
                          + "\"0-disabled\":{\"disabled\":true,\"use_token_endpoint_proxy\":true},"
                          + "\"1-public\":{\"use_token_endpoint_proxy\":false},"
                          + "\"a-failing\":{\"oauth_scopes\":\"api://a\",\"use_token_endpoint_proxy\":true},"
                          + "\"a-failing-dup\":{\"id\":\"a-failing\",\"oauth_scopes\":\"api://a\","
                          + "\"use_token_endpoint_proxy\":true},"
                          + "\"b-vuln/prod\":{\"client_id\":\"c3\",\"scopes\":\"api://b\","
                          + "\"use_token_endpoint_proxy\":true}}});");
            }
            if (method.equals("POST")
                && (path.equals("/js/oidc-oauth/") || path.equals("/js/oidc-oauth"))) {
              dotSegmentHits.incrementAndGet();
              return new MockResponse().setResponseCode(HttpStatus.BAD_REQUEST.code());
            }
            if (method.equals("POST") && path.equals("/js/oidc-oauth/token-endpoint/a-failing")) {
              firstServerHits.incrementAndGet();
              return new MockResponse()
                  .setResponseCode(HttpStatus.BAD_REQUEST.code())
                  .setHeader("Content-Type", "application/json")
                  .setBody("{\"error\":\"unsupported_grant_type\"}");
            }
            if (method.equals("POST")
                && path.equals("/js/oidc-oauth/token-endpoint/b-vuln%2Fprod")) {
              return new MockResponse()
                  .setResponseCode(HttpStatus.OK.code())
                  .setHeader("Content-Type", "application/json")
                  .setBody("{\"access_token\":\"" + jwt + "\",\"token_type\":\"Bearer\"}");
            }
            return new MockResponse()
                .setResponseCode(HttpStatus.NOT_FOUND.code())
                .setHeader("Content-Type", "application/json")
                .setBody("{\"error\":\"not_found\"}");
          }
        });

    DetectionReportList reports =
        detector.detect(createTargetInfo(), ImmutableList.of(createWebService("http", "")));

    assertThat(dotSegmentHits.get()).isEqualTo(0);
    assertThat(firstServerHits.get()).isEqualTo(1);
    assertThat(reports.getDetectionReportsList()).hasSize(1);
    assertThat(
            reports
                .getDetectionReports(0)
                .getVulnerability()
                .getAdditionalDetails(0)
                .getTextData()
                .getText())
        .contains("resource_server_id=\"b-vuln/prod\"");
  }

  @Test
  public void detect_whenApplicationRootReturns404_fallsBackToWebRootInOrder()
      throws InterruptedException {
    String jwt = validTestJwt();
    mockWebServer.setDispatcher(
        new Dispatcher() {
          @Override
          public MockResponse dispatch(RecordedRequest request) {
            String path = requireNonNullElse(request.getPath(), "");
            if (path.equals("/js/oidc-oauth/bootstrap.js")) {
              return new MockResponse()
                  .setResponseCode(HttpStatus.OK.code())
                  .setHeader("Content-Type", "text/javascript")
                  .setBody(
                      "var oauth_enabled = true; var oauth_client_id = 'legacy-client';"
                          + " var oauth_resource_id = 'rabbitmq';");
            }
            if (path.equals("/js/oidc-oauth/token-endpoint/rabbitmq")) {
              return new MockResponse()
                  .setResponseCode(HttpStatus.OK.code())
                  .setHeader("Content-Type", "application/json")
                  .setBody("{\"access_token\":\"" + jwt + "\"}");
            }
            return new MockResponse()
                .setResponseCode(HttpStatus.NOT_FOUND.code())
                .setHeader("Content-Type", "application/json")
                .setBody("{\"error\":\"not_found\"}");
          }
        });

    DetectionReportList reports =
        detector.detect(createTargetInfo(), ImmutableList.of(createWebService("http", "/wrong/")));

    assertThat(reports.getDetectionReportsList()).hasSize(1);
    assertThat(mockWebServer.takeRequest().getPath())
        .isEqualTo("/wrong/js/oidc-oauth/bootstrap.js");
    assertThat(mockWebServer.takeRequest().getPath()).isEqualTo("/js/oidc-oauth/bootstrap.js");
  }

  @Test
  public void detect_whenPatchedBrokerAtApplicationRoot_doesNotFallBackToWebRoot() {
    mockWebServer.setDispatcher(
        new Dispatcher() {
          @Override
          public MockResponse dispatch(RecordedRequest request) {
            String path = requireNonNullElse(request.getPath(), "");
            if (path.endsWith("/js/oidc-oauth/bootstrap.js")) {
              return new MockResponse()
                  .setResponseCode(HttpStatus.OK.code())
                  .setHeader("Content-Type", "text/javascript")
                  .setBody(
                      "set_oauth_settings({\"oauth_enabled\":true,"
                          + "\"oauth_client_id\":\"c1\",\"oauth_scopes\":\"openid\"});");
            }
            return new MockResponse()
                .setResponseCode(HttpStatus.BAD_REQUEST.code())
                .setHeader("Content-Type", "application/json")
                .setBody("{\"error\":\"unsupported_grant_type\"}");
          }
        });

    DetectionReportList reports =
        detector.detect(createTargetInfo(), ImmutableList.of(createWebService("http", "/prefix/")));

    assertThat(reports.getDetectionReportsList()).isEmpty();
    assertThat(mockWebServer.getRequestCount()).isEqualTo(2);
  }

  @Test
  public void detect_whenTransportErrorAtApplicationRoot_abortsWithoutFallback() {
    mockWebServer.enqueue(new MockResponse().setSocketPolicy(SocketPolicy.DISCONNECT_AT_START));

    DetectionReportList reports =
        detector.detect(createTargetInfo(), ImmutableList.of(createWebService("http", "/prefix/")));

    assertThat(reports.getDetectionReportsList()).isEmpty();
    assertThat(mockWebServer.getRequestCount()).isEqualTo(1);
  }

  @Test
  public void detect_whenOAuthDisabled_returnsEmptyWithoutProbingTokenEndpoint() {
    mockWebServer.enqueue(
        new MockResponse()
            .setResponseCode(HttpStatus.OK.code())
            .setHeader("Content-Type", "text/javascript")
            .setBody(
                "set_oauth_settings({\"oauth_enabled\":false,\"oauth_client_id\":\"c1\","
                    + "\"oauth_resource_servers\":{\"rabbitmq\":{\"id\":\"rabbitmq\","
                    + "\"use_token_endpoint_proxy\":true}}});"));

    DetectionReportList reports =
        detector.detect(createTargetInfo(), ImmutableList.of(createWebService("http", "")));

    assertThat(reports.getDetectionReportsList()).isEmpty();
    assertThat(mockWebServer.getRequestCount()).isEqualTo(1);
  }

  @Test
  public void detect_whenResourceServersOptOutOfProxy_sendsZeroPostProbes() {
    mockWebServer.enqueue(
        new MockResponse()
            .setResponseCode(HttpStatus.OK.code())
            .setHeader("Content-Type", "text/javascript")
            .setBody(
                "set_oauth_settings({\"oauth_enabled\":true,\"oauth_client_id\":\"pkce-client\","
                    + "\"oauth_resource_servers\":{\"rabbitmq\":{\"id\":\"rabbitmq\","
                    + "\"use_token_endpoint_proxy\":false}}});"));
    mockWebServer.enqueue(
        new MockResponse()
            .setResponseCode(HttpStatus.OK.code())
            .setHeader("Content-Type", "text/javascript")
            .setBody(
                "set_oauth_settings({\"oauth_enabled\":true,\"oauth_client_id\":\"pkce-client\","
                    + "\"use_token_endpoint_proxy\":false,"
                    + "\"oauth_resource_servers\":{\"rabbitmq\":{\"id\":\"rabbitmq\"}}});"));

    NetworkService svc = createWebService("http", "");
    assertThat(detector.detect(createTargetInfo(), ImmutableList.of(svc)).getDetectionReportsList())
        .isEmpty();
    assertThat(detector.detect(createTargetInfo(), ImmutableList.of(svc)).getDetectionReportsList())
        .isEmpty();
    assertThat(mockWebServer.getRequestCount()).isEqualTo(2);
  }

  @Test
  public void detect_whenTokenEndpointEchoesRequest_returnsEmpty() {
    mockWebServer.setDispatcher(
        new Dispatcher() {
          @Override
          public MockResponse dispatch(RecordedRequest request) {
            String method = requireNonNullElse(request.getMethod(), "");
            String path = requireNonNullElse(request.getPath(), "");
            if (method.equals("GET") && path.equals("/js/oidc-oauth/bootstrap.js")) {
              return new MockResponse()
                  .setResponseCode(HttpStatus.OK.code())
                  .setHeader("Content-Type", "text/javascript")
                  .setBody(
                      "set_oauth_settings({\"oauth_enabled\":true,\"oauth_client_id\":\"c1\"});");
            }
            return new MockResponse()
                .setResponseCode(HttpStatus.OK.code())
                .setHeader("Content-Type", "application/json")
                .setBody(request.getBody().readUtf8());
          }
        });

    DetectionReportList echoReports =
        detector.detect(createTargetInfo(), ImmutableList.of(createWebService("http", "")));

    assertThat(echoReports.getDetectionReportsList()).isEmpty();
    assertThat(mockWebServer.getRequestCount()).isEqualTo(2);
  }

  @Test
  public void detect_whenEndpointsRedirectOffTarget_doesNotFollowRedirects() throws IOException {
    String jwt = validTestJwt();
    try (MockWebServer offTarget = new MockWebServer()) {
      offTarget.start(loopback, 0);
      offTarget.setDispatcher(
          new Dispatcher() {
            @Override
            public MockResponse dispatch(RecordedRequest request) {
              return new MockResponse()
                  .setResponseCode(HttpStatus.OK.code())
                  .setHeader("Content-Type", "application/json")
                  .setBody("{\"access_token\":\"" + jwt + "\",\"name\":\"leaked\"}");
            }
          });
      String offBase = "http://" + toUriAuthority(forIpAndPort(loopbackIp, offTarget.getPort()));

      // 1. Redirect on bootstrap.js -> 0 reports, 0 hits on offTarget.
      mockWebServer.enqueue(
          new MockResponse()
              .setResponseCode(HttpStatus.FOUND.code())
              .setHeader("Location", offBase + "/js/oidc-oauth/bootstrap.js"));
      assertThat(
              detector
                  .detect(createTargetInfo(), ImmutableList.of(createWebService("http", "")))
                  .getDetectionReportsList())
          .isEmpty();

      // 2. Redirect on token-endpoint -> 0 reports, 0 hits on offTarget.
      mockWebServer.enqueue(
          new MockResponse()
              .setResponseCode(HttpStatus.OK.code())
              .setBody("set_oauth_settings({\"oauth_enabled\":true,\"oauth_client_id\":\"c1\"});"));
      mockWebServer.enqueue(
          new MockResponse()
              .setResponseCode(HttpStatus.TEMPORARY_REDIRECT.code())
              .setHeader("Location", offBase + "/js/oidc-oauth/token-endpoint/rabbitmq"));
      assertThat(
              detector
                  .detect(createTargetInfo(), ImmutableList.of(createWebService("http", "")))
                  .getDetectionReportsList())
          .isEmpty();

      // 3. Redirect on /api/whoami -> 1 report without whoami confirmation, 0 hits on offTarget.
      mockWebServer.enqueue(
          new MockResponse()
              .setResponseCode(HttpStatus.OK.code())
              .setBody("set_oauth_settings({\"oauth_enabled\":true,\"oauth_client_id\":\"c1\"});"));
      mockWebServer.enqueue(
          new MockResponse()
              .setResponseCode(HttpStatus.OK.code())
              .setHeader("Content-Type", "application/json")
              .setBody("{\"access_token\":\"" + jwt + "\",\"token_type\":\"Bearer\"}"));
      mockWebServer.enqueue(
          new MockResponse()
              .setResponseCode(HttpStatus.FOUND.code())
              .setHeader("Location", offBase + "/api/whoami"));
      DetectionReportList whoamiRedirectReports =
          detector.detect(createTargetInfo(), ImmutableList.of(createWebService("http", "")));
      assertThat(whoamiRedirectReports.getDetectionReportsList()).hasSize(1);
      assertThat(
              whoamiRedirectReports
                  .getDetectionReports(0)
                  .getVulnerability()
                  .getAdditionalDetails(0)
                  .getTextData()
                  .getText())
          .contains("/api/whoami not confirmed");

      assertThat(offTarget.getRequestCount()).isEqualTo(0);
    }
  }

  @Test
  public void candidateRootUrls_rejectsUntrustedOrForbiddenApplicationRoots() {
    String primaryAuthority = toUriAuthority(forIpAndPort(loopbackIp, mockWebServer.getPort()));
    String primaryBase = "http://" + primaryAuthority;
    assertThat(
            RabbitMqOAuthProxyAuthBypassDetector.candidateRootUrls(
                createWebService("http", primaryBase + "/mgmt")))
        .containsExactly(primaryBase + "/mgmt/", primaryBase + "/")
        .inOrder();
    String offBase = "http://127.0.0.1:65534";
    for (String badRoot :
        ImmutableList.of(
            offBase + "/mgmt",
            "https://" + primaryAuthority + "/mgmt",
            "http://user:pass@" + primaryAuthority + "/mgmt",
            "http://evil.example/mgmt",
            "//evil.example/mgmt",
            "http:opaque/mgmt",
            "http://[invalid",
            "/mgmt?query=1",
            "/mgmt#frag",
            "/mgmt\\sub",
            "/mgmt\u0000bad",
            "/mgmt/../secret",
            "/mgmt//double",
            "/killall",
            primaryBase + "/killall",
            primaryBase + "/")) {
      assertThat(
              RabbitMqOAuthProxyAuthBypassDetector.candidateRootUrls(
                  createWebService("http", badRoot)))
          .containsExactly(primaryBase + "/");
    }

    NetworkService portlessHttp =
        NetworkService.newBuilder()
            .setNetworkEndpoint(forIp(loopbackIp))
            .setTransportProtocol(TransportProtocol.TCP)
            .setServiceName("http")
            .setServiceContext(
                ServiceContext.newBuilder()
                    .setWebServiceContext(
                        WebServiceContext.newBuilder().setApplicationRoot(offBase + "/mgmt")))
            .build();
    assertThat(RabbitMqOAuthProxyAuthBypassDetector.candidateRootUrls(portlessHttp)).hasSize(1);

    String portlessHost = toUriAuthority(forIp(loopbackIp));
    NetworkService portlessHttps =
        NetworkService.newBuilder()
            .setNetworkEndpoint(forIp(loopbackIp))
            .setTransportProtocol(TransportProtocol.TCP)
            .setServiceName("https")
            .addSupportedSslVersions("TLSv1.3")
            .setServiceContext(
                ServiceContext.newBuilder()
                    .setWebServiceContext(
                        WebServiceContext.newBuilder()
                            .setApplicationRoot("https://" + portlessHost + "/mgmt")))
            .build();
    assertThat(RabbitMqOAuthProxyAuthBypassDetector.candidateRootUrls(portlessHttps))
        .containsExactly("https://" + portlessHost + "/mgmt/", "https://" + portlessHost + "/")
        .inOrder();

    NetworkService underscoreHostFullAppRoot =
        NetworkService.newBuilder()
            .setNetworkEndpoint(forHostnameAndPort("rabbit_mq", 15672))
            .setTransportProtocol(TransportProtocol.TCP)
            .setServiceName("http")
            .setServiceContext(
                ServiceContext.newBuilder()
                    .setWebServiceContext(
                        WebServiceContext.newBuilder()
                            .setApplicationRoot("http://rabbit_mq:15672/mgmt")))
            .build();
    assertThat(RabbitMqOAuthProxyAuthBypassDetector.candidateRootUrls(underscoreHostFullAppRoot))
        .containsExactly("http://rabbit_mq:15672/");

    NetworkService underscoreHostRelAppRoot =
        underscoreHostFullAppRoot.toBuilder()
            .setServiceContext(
                ServiceContext.newBuilder()
                    .setWebServiceContext(
                        WebServiceContext.newBuilder().setApplicationRoot("/mgmt")))
            .build();
    assertThat(RabbitMqOAuthProxyAuthBypassDetector.candidateRootUrls(underscoreHostRelAppRoot))
        .containsExactly("http://rabbit_mq:15672/mgmt/", "http://rabbit_mq:15672/")
        .inOrder();

    NetworkService underscoreHostnameOnlyFullAppRoot =
        NetworkService.newBuilder()
            .setNetworkEndpoint(forHostname("rabbit_mq"))
            .setTransportProtocol(TransportProtocol.TCP)
            .setServiceName("http")
            .setServiceContext(
                ServiceContext.newBuilder()
                    .setWebServiceContext(
                        WebServiceContext.newBuilder().setApplicationRoot("http://rabbit_mq/mgmt")))
            .build();
    assertThat(
            RabbitMqOAuthProxyAuthBypassDetector.candidateRootUrls(
                underscoreHostnameOnlyFullAppRoot))
        .containsExactly("http://rabbit_mq/");

    NetworkService underscoreHostnameOnlyRelAppRoot =
        underscoreHostnameOnlyFullAppRoot.toBuilder()
            .setServiceContext(
                ServiceContext.newBuilder()
                    .setWebServiceContext(
                        WebServiceContext.newBuilder().setApplicationRoot("/mgmt")))
            .build();
    assertThat(
            RabbitMqOAuthProxyAuthBypassDetector.candidateRootUrls(
                underscoreHostnameOnlyRelAppRoot))
        .containsExactly("http://rabbit_mq/mgmt/", "http://rabbit_mq/")
        .inOrder();

    NetworkService invalidUriHostFullAppRoot =
        NetworkService.newBuilder()
            .setNetworkEndpoint(forHostnameAndPort("bad host", 15672))
            .setTransportProtocol(TransportProtocol.TCP)
            .setServiceName("http")
            .setServiceContext(
                ServiceContext.newBuilder()
                    .setWebServiceContext(
                        WebServiceContext.newBuilder()
                            .setApplicationRoot("http://bad host:15672/mgmt")))
            .build();
    assertThat(RabbitMqOAuthProxyAuthBypassDetector.candidateRootUrls(invalidUriHostFullAppRoot))
        .containsExactly("http://bad host:15672/");
  }

  @Test
  public void candidateRootUrls_withUnderscoreHostname_handlesNonRfc2396HostSafely() {
    NetworkService rabbitMq =
        NetworkService.newBuilder()
            .setNetworkEndpoint(forHostname("rabbit_mq"))
            .setTransportProtocol(TransportProtocol.TCP)
            .setServiceName("http")
            .setServiceContext(
                ServiceContext.newBuilder()
                    .setWebServiceContext(
                        WebServiceContext.newBuilder().setApplicationRoot("http://rabbitmq/mgmt")))
            .build();
    assertThat(RabbitMqOAuthProxyAuthBypassDetector.candidateRootUrls(rabbitMq))
        .containsExactly("http://rabbit_mq/");

    NetworkService rabbitMqWithPort =
        NetworkService.newBuilder()
            .setNetworkEndpoint(forHostnameAndPort("rabbit_mq", 15672))
            .setTransportProtocol(TransportProtocol.TCP)
            .setServiceName("http")
            .setServiceContext(
                ServiceContext.newBuilder()
                    .setWebServiceContext(
                        WebServiceContext.newBuilder()
                            .setApplicationRoot("http://rabbitmq:15672/mgmt")))
            .build();
    assertThat(RabbitMqOAuthProxyAuthBypassDetector.candidateRootUrls(rabbitMqWithPort))
        .containsExactly("http://rabbit_mq:15672/");
  }

  @Test
  public void validateSignedJwt_acceptsSignedJwtWithSubjectAndIssOrExp() {
    byte[] sig32 = new byte[32];
    Arrays.fill(sig32, (byte) 0x11);

    JsonObject algRs256 = new JsonObject();
    algRs256.addProperty("alg", "RS256");

    JsonObject validClaimsExpOnly = new JsonObject();
    validClaimsExpOnly.addProperty("client_id", "c1");
    validClaimsExpOnly.addProperty("exp", 1900000000L);

    JsonObject validClaimsIssOnly = new JsonObject();
    validClaimsIssOnly.addProperty("azp", "c1");
    validClaimsIssOnly.addProperty("iss", "https://idp.example");

    JsonObject validWithinClockSkew = new JsonObject();
    validWithinClockSkew.addProperty("sub", "u");
    validWithinClockSkew.addProperty("exp", FIXED_NOW.minusSeconds(120L).getEpochSecond());

    assertThat(
            RabbitMqOAuthProxyAuthBypassDetector.validateSignedJwt(
                buildTestJwt(algRs256, validClaimsExpOnly, sig32), FIXED_NOW))
        .isPresent();
    assertThat(
            RabbitMqOAuthProxyAuthBypassDetector.validateSignedJwt(
                buildTestJwt(algRs256, validClaimsIssOnly, sig32), FIXED_NOW))
        .isPresent();
    assertThat(
            RabbitMqOAuthProxyAuthBypassDetector.validateSignedJwt(
                buildTestJwt(algRs256, validWithinClockSkew, sig32), FIXED_NOW))
        .isPresent();
  }

  @Test
  public void validateSignedJwt_rejectsMalformedOrUnsignedTokens() {
    byte[] sig32 = new byte[32];
    Arrays.fill(sig32, (byte) 0x11);

    JsonObject algRs256 = new JsonObject();
    algRs256.addProperty("alg", "RS256");

    JsonObject algNone = new JsonObject();
    algNone.addProperty("alg", "NONE");

    JsonObject missingAlg = new JsonObject();
    missingAlg.addProperty("typ", "JWT");

    JsonObject validClaimsExpOnly = new JsonObject();
    validClaimsExpOnly.addProperty("client_id", "c1");
    validClaimsExpOnly.addProperty("exp", 1900000000L);

    JsonObject missingSub = new JsonObject();
    missingSub.addProperty("exp", 1900000000L);

    JsonObject missingExpAndIss = new JsonObject();
    missingExpAndIss.addProperty("sub", "u");

    JsonObject expiredWithIss = new JsonObject();
    expiredWithIss.addProperty("sub", "u");
    expiredWithIss.addProperty("iss", "https://idp.example");
    expiredWithIss.addProperty("exp", FIXED_NOW.minusSeconds(600L).getEpochSecond());

    JsonObject nonNumericExpWithIss = new JsonObject();
    nonNumericExpWithIss.addProperty("sub", "u");
    nonNumericExpWithIss.addProperty("iss", "https://idp.example");
    nonNumericExpWithIss.addProperty("exp", "never");

    assertThat(RabbitMqOAuthProxyAuthBypassDetector.validateSignedJwt("", FIXED_NOW)).isEmpty();
    assertThat(
            RabbitMqOAuthProxyAuthBypassDetector.validateSignedJwt(
                "a".repeat(RabbitMqOAuthProxyAuthBypassDetector.MAX_JWT_LEN + 1), FIXED_NOW))
        .isEmpty();
    assertThat(RabbitMqOAuthProxyAuthBypassDetector.validateSignedJwt("a.b", FIXED_NOW)).isEmpty();
    assertThat(
            RabbitMqOAuthProxyAuthBypassDetector.validateSignedJwt(
                "eyJhbGciOiJSUzI1NiJ9.a.b+c==", FIXED_NOW))
        .isEmpty();
    assertThat(
            RabbitMqOAuthProxyAuthBypassDetector.validateSignedJwt(
                buildTestJwt(algNone, validClaimsExpOnly, sig32), FIXED_NOW))
        .isEmpty();
    assertThat(
            RabbitMqOAuthProxyAuthBypassDetector.validateSignedJwt(
                buildTestJwt(missingAlg, validClaimsExpOnly, sig32), FIXED_NOW))
        .isEmpty();
    assertThat(
            RabbitMqOAuthProxyAuthBypassDetector.validateSignedJwt(
                buildTestJwt(algRs256, validClaimsExpOnly, new byte[] {1, 2, 3}), FIXED_NOW))
        .isEmpty();
    assertThat(
            RabbitMqOAuthProxyAuthBypassDetector.validateSignedJwt(
                buildTestJwt(algRs256, missingSub, sig32), FIXED_NOW))
        .isEmpty();
    assertThat(
            RabbitMqOAuthProxyAuthBypassDetector.validateSignedJwt(
                buildTestJwt(algRs256, missingExpAndIss, sig32), FIXED_NOW))
        .isEmpty();
    assertThat(
            RabbitMqOAuthProxyAuthBypassDetector.validateSignedJwt(
                buildTestJwt(algRs256, expiredWithIss, sig32), FIXED_NOW))
        .isEmpty();
    assertThat(
            RabbitMqOAuthProxyAuthBypassDetector.validateSignedJwt(
                buildTestJwt(algRs256, nonNumericExpWithIss, sig32), FIXED_NOW))
        .isEmpty();

    String validSigB64 = Base64.getUrlEncoder().withoutPadding().encodeToString(sig32);
    assertThat(RabbitMqOAuthProxyAuthBypassDetector.validateSignedJwt("a.b.c", FIXED_NOW))
        .isEmpty();
    assertThat(
            RabbitMqOAuthProxyAuthBypassDetector.validateSignedJwt(
                "e10.W10." + validSigB64, FIXED_NOW))
        .isEmpty();
    assertThat(
            RabbitMqOAuthProxyAuthBypassDetector.validateSignedJwt(
                "e2JhZA.e30." + validSigB64, FIXED_NOW))
        .isEmpty();
  }

  @Test
  public void parseAndValidateTokenPayload_rejectsNonJsonErrorOrNonBearer() {
    String validJwt = validTestJwt();
    assertThat(
            RabbitMqOAuthProxyAuthBypassDetector.parseAndValidateTokenPayload(
                "text/html", "{\"access_token\":\"" + validJwt + "\"}", FIXED_NOW))
        .isEmpty();
    assertThat(
            RabbitMqOAuthProxyAuthBypassDetector.parseAndValidateTokenPayload(
                "application/json",
                "{\"access_token\":\"" + validJwt + "\",\"error\":\"invalid_grant\"}",
                FIXED_NOW))
        .isEmpty();
    assertThat(
            RabbitMqOAuthProxyAuthBypassDetector.parseAndValidateTokenPayload(
                "application/json",
                "{\"access_token\":\"" + validJwt + "\",\"token_type\":\"MAC\"}",
                FIXED_NOW))
        .isEmpty();
    assertThat(
            RabbitMqOAuthProxyAuthBypassDetector.parseAndValidateTokenPayload(
                "application/json", "[]", FIXED_NOW))
        .isEmpty();
    assertThat(
            RabbitMqOAuthProxyAuthBypassDetector.parseAndValidateTokenPayload(
                "application/json", "{bad", FIXED_NOW))
        .isEmpty();
    assertThat(
            RabbitMqOAuthProxyAuthBypassDetector.parseAndValidateTokenPayload(
                "application/jwt+json; charset=utf-8",
                "{\"access_token\":\"" + validJwt + "\",\"token_type\":\"Bearer\"}",
                FIXED_NOW))
        .isPresent();
  }

  @Test
  public void parseBootstrapTargets_handlesArrayLegacyAndEmptyMapForms() {
    ImmutableList<OAuthProxyTarget> arrayTargets =
        RabbitMqOAuthProxyAuthBypassDetector.parseBootstrapTargets(
            "set_oauth_settings({\"oauth_enabled\":true,\"label\":\"a}\\\"b\","
                + "\"oauth_resource_servers\":[{\"id\":\"srv1\",\"oauth_client_id\":\"cid1\","
                + "\"oauth_use_token_endpoint_proxy\":true},123,{\"id\":\"missing-cid\"}]});");
    assertThat(arrayTargets).hasSize(1);
    assertThat(arrayTargets.get(0).resourceId()).isEqualTo("srv1");

    for (String emptyJs :
        ImmutableList.of(
            "set_oauth_settings();",
            "set_oauth_settings({\"unclosed\":true",
            "set_oauth_settings({invalid_json});",
            "set_oauth_settings({\"oauth_enabled\":{},\"oauth_client_id\":123,"
                + "\"oauth_resource_servers\":{\"bad\":123,\"no_cid\":{}}});",
            "set_oauth_settings({\"oauth_enabled\":true,\"oauth_client_id\":\"c1\","
                + "\"oauth_resource_id\":\"..\",\"oauth_resource_servers\":{}});",
            "var oauth_enabled = true; var use_token_endpoint_proxy = false;"
                + " var oauth_client_id = 'c1';",
            "var oauth_enabled = true; var oauth_client_id = 'c1'; var oauth_resource_id = '..';",
            "var unrelated_var = 'x'; var oauth_client_id = 'c1';")) {
      assertThat(RabbitMqOAuthProxyAuthBypassDetector.parseBootstrapTargets(emptyJs)).isEmpty();
    }

    ImmutableList<OAuthProxyTarget> legacyDefault =
        RabbitMqOAuthProxyAuthBypassDetector.parseBootstrapTargets(
            "var oauth_enabled = true; var oauth_client_id = 'c1';");
    assertThat(legacyDefault).hasSize(1);
    assertThat(legacyDefault.get(0).resourceId()).isEqualTo("rabbitmq");

    ImmutableList<OAuthProxyTarget> emptyMapFallback =
        RabbitMqOAuthProxyAuthBypassDetector.parseBootstrapTargets(
            "set_oauth_settings({\"oauth_enabled\":true,\"oauth_client_id\":\"top-cid\","
                + "\"oauth_resource_servers\":{}});");
    assertThat(emptyMapFallback).hasSize(1);
    assertThat(emptyMapFallback.get(0).clientId()).isEqualTo("top-cid");
  }

  @Test
  public void sanitizeDetail_truncatesAndStripsUnsafeCharacters() {
    assertThat(
            RabbitMqOAuthProxyAuthBypassDetector.sanitizeDetailField(
                "x".repeat(200), RabbitMqOAuthProxyAuthBypassDetector.MAX_DETAIL_FIELD_CHARS))
        .hasLength(RabbitMqOAuthProxyAuthBypassDetector.MAX_DETAIL_FIELD_CHARS);
    String sanitizedUrl =
        RabbitMqOAuthProxyAuthBypassDetector.sanitizeDetailUrl(
            "http://user@host/path`\"\n" + "a".repeat(600));
    assertThat(sanitizedUrl).hasLength(RabbitMqOAuthProxyAuthBypassDetector.MAX_DETAIL_URL_CHARS);
    assertThat(sanitizedUrl).doesNotContain("@");
    List<String> tags = new ArrayList<>();
    tags.add("  ");
    for (int i = 0; i < 20; i++) {
      tags.add("tag" + i);
    }
    assertThat(RabbitMqOAuthProxyAuthBypassDetector.formatSanitizedTags(tags))
        .doesNotContain("tag16");
  }

  @Test
  public void detect_whenTokenRequestFails_returnsEmptyAndAbortsRemainingServersOnDisconnect() {
    AtomicInteger bootCall = new AtomicInteger();
    AtomicInteger step = new AtomicInteger();
    AtomicInteger forbiddenHits = new AtomicInteger();
    AtomicInteger hangHits = new AtomicInteger();
    AtomicInteger secondServerHits = new AtomicInteger();
    mockWebServer.setDispatcher(
        new Dispatcher() {
          @Override
          public MockResponse dispatch(RecordedRequest request) {
            String path = requireNonNullElse(request.getPath(), "");
            if (path.equals("/js/oidc-oauth/bootstrap.js")) {
              if (bootCall.incrementAndGet() == 2) {
                return new MockResponse()
                    .setResponseCode(HttpStatus.OK.code())
                    .setHeader("Content-Type", "text/javascript")
                    .setBody(
                        "set_oauth_settings({\"oauth_enabled\":true,\"oauth_resource_servers\":{"
                            + "\"0-forbid\":{\"id\":\"killall\",\"oauth_client_id\":\"c0\"},"
                            + "\"1-hang\":{\"id\":\"1-hang\",\"oauth_client_id\":\"c1\"},"
                            + "\"2-after\":{\"id\":\"second\",\"oauth_client_id\":\"c2\"}}});");
              }
              return new MockResponse()
                  .setResponseCode(HttpStatus.OK.code())
                  .setHeader("Content-Type", "text/javascript")
                  .setBody(
                      "set_oauth_settings({\"oauth_enabled\":true,\"oauth_client_id\":\"c1\","
                          + "\"oauth_scopes\":\"openid profile\"});");
            }
            if (path.equals("/js/oidc-oauth/token-endpoint/killall")) {
              forbiddenHits.incrementAndGet();
              return new MockResponse().setResponseCode(HttpStatus.NOT_FOUND.code());
            }
            if (path.equals("/js/oidc-oauth/token-endpoint/1-hang")) {
              hangHits.incrementAndGet();
              return new MockResponse().setSocketPolicy(SocketPolicy.DISCONNECT_AFTER_REQUEST);
            }
            if (path.equals("/js/oidc-oauth/token-endpoint/second")) {
              secondServerHits.incrementAndGet();
              return new MockResponse().setResponseCode(HttpStatus.OK.code());
            }
            if (path.equals("/js/oidc-oauth/token-endpoint/rabbitmq")) {
              int cur = step.incrementAndGet();
              return switch (cur) {
                case 1 ->
                    new MockResponse()
                        .setResponseCode(HttpStatus.BAD_REQUEST.code())
                        .setBody("plain bad request");
                case 2 ->
                    new MockResponse()
                        .setResponseCode(HttpStatus.BAD_REQUEST.code())
                        .setHeader("Content-Type", "application/json")
                        .setBody("{\"error\":\"invalid_scope\"}");
                default ->
                    new MockResponse().setSocketPolicy(SocketPolicy.DISCONNECT_AFTER_REQUEST);
              };
            }
            return new MockResponse().setResponseCode(HttpStatus.NOT_FOUND.code());
          }
        });

    NetworkService svc = createWebService("http", "");
    assertThat(detector.detect(createTargetInfo(), ImmutableList.of(svc)).getDetectionReportsList())
        .isEmpty();
    assertThat(detector.detect(createTargetInfo(), ImmutableList.of(svc)).getDetectionReportsList())
        .isEmpty();
    assertThat(detector.detect(createTargetInfo(), ImmutableList.of(svc)).getDetectionReportsList())
        .isEmpty();
    assertThat(forbiddenHits.get()).isEqualTo(0);
    assertThat(hangHits.get()).isEqualTo(1);
    assertThat(secondServerHits.get()).isEqualTo(0);
  }

  @Test
  public void detect_whenWhoamiMalformed_reportsWithoutWhoamiConfirmation() {
    String jwt = validTestJwt();
    AtomicInteger whoamiStep = new AtomicInteger();
    mockWebServer.setDispatcher(
        new Dispatcher() {
          @Override
          public MockResponse dispatch(RecordedRequest request) {
            String path = requireNonNullElse(request.getPath(), "");
            if (path.equals("/js/oidc-oauth/bootstrap.js")) {
              return new MockResponse()
                  .setResponseCode(HttpStatus.OK.code())
                  .setHeader("Content-Type", "text/javascript")
                  .setBody(
                      "set_oauth_settings({\"oauth_enabled\":true,\"oauth_client_id\":\"c1\"});");
            }
            if (path.equals("/js/oidc-oauth/token-endpoint/rabbitmq")) {
              return new MockResponse()
                  .setResponseCode(HttpStatus.OK.code())
                  .setHeader("Content-Type", "application/json")
                  .setBody("{\"access_token\":\"" + jwt + "\"}");
            }
            if (path.equals("/api/whoami")) {
              int cur = whoamiStep.incrementAndGet();
              return switch (cur) {
                case 1 ->
                    new MockResponse()
                        .setResponseCode(HttpStatus.OK.code())
                        .setHeader("Content-Type", "application/json")
                        .setBody("[]");
                case 2 ->
                    new MockResponse()
                        .setResponseCode(HttpStatus.OK.code())
                        .setHeader("Content-Type", "application/json")
                        .setBody("{\"name\":\"\"}");
                default ->
                    new MockResponse()
                        .setResponseCode(HttpStatus.OK.code())
                        .setHeader("Content-Type", "application/json")
                        .setBody("{bad");
              };
            }
            return new MockResponse().setResponseCode(HttpStatus.NOT_FOUND.code());
          }
        });

    NetworkService svc = createWebService("http", "");
    for (int i = 0; i < 3; i++) {
      DetectionReportList reports = detector.detect(createTargetInfo(), ImmutableList.of(svc));
      assertThat(reports.getDetectionReportsList()).hasSize(1);
      assertThat(
              reports
                  .getDetectionReports(0)
                  .getVulnerability()
                  .getAdditionalDetails(0)
                  .getTextData()
                  .getText())
          .contains("/api/whoami not confirmed");
    }
  }
}
