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

import static com.google.common.truth.Truth.assertThat;
import static com.google.tsunami.common.data.NetworkEndpointUtils.forHostnameAndPort;
import static com.google.tsunami.common.data.NetworkEndpointUtils.forIp;
import static com.google.tsunami.common.data.NetworkEndpointUtils.forIpAndHostname;
import static com.google.tsunami.common.data.NetworkEndpointUtils.forIpAndPort;
import static java.nio.charset.StandardCharsets.US_ASCII;
import static java.nio.charset.StandardCharsets.UTF_16LE;

import com.google.common.collect.ImmutableList;
import com.google.common.collect.ImmutableMap;
import com.google.errorprone.annotations.CanIgnoreReturnValue;
import com.google.tsunami.common.net.socket.DefaultTsunamiSocketFactory;
import com.google.tsunami.common.net.socket.TsunamiSocketFactory;
import com.google.tsunami.plugins.detectors.credentials.genericweakcredentialdetector.clients.rdp.RdpCredentialClient;
import com.google.tsunami.plugins.detectors.credentials.genericweakcredentialdetector.proto.CredentialType;
import com.google.tsunami.plugins.detectors.credentials.genericweakcredentialdetector.proto.TargetService;
import com.google.tsunami.plugins.detectors.credentials.genericweakcredentialdetector.provider.TestCredential;
import com.google.tsunami.proto.NetworkEndpoint;
import com.google.tsunami.proto.NetworkService;
import com.google.tsunami.proto.Port;
import com.google.tsunami.proto.TransportProtocol;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import javax.net.SocketFactory;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.JUnit4;

/** Unit tests for {@link RdpCredentialTester}. */
@RunWith(JUnit4.class)
public final class RdpCredentialTesterTest {
  private static final InetAddress LOOPBACK_ADDR = createLoopbackAddress();
  private static final String LOOPBACK_HOST = LOOPBACK_ADDR.getHostAddress();

  private String previousAllowInternal;
  private ExecutorService executor;
  private SSLContext serverSslContext;
  private byte[] serverSubjectPublicKey;
  private TsunamiSocketFactory socketFactory;
  private RdpCredentialTester tester;

  private static InetAddress createLoopbackAddress() {
    try {
      return InetAddress.getByAddress(new byte[] {127, 0, 0, 1});
    } catch (IOException e) {
      throw new AssertionError(e);
    }
  }

  @Before
  public void setUp() throws Exception {
    previousAllowInternal = System.getProperty("tsunami.allowInternalConnections");
    System.setProperty("tsunami.allowInternalConnections", "true");
    executor = Executors.newCachedThreadPool();

    GeneratedIdentity id = generateSelfSignedIdentity();
    serverSslContext = id.sslContext;
    serverSubjectPublicKey = id.subjectPublicKey;

    socketFactory =
        new DefaultTsunamiSocketFactory(
            SocketFactory.getDefault(),
            createTrustAllClientSslSocketFactory(),
            Duration.ofSeconds(2),
            Duration.ofSeconds(2));
    tester =
        new RdpCredentialTester(
            new RdpCredentialClient(socketFactory, Duration.ofSeconds(2), Duration.ofMillis(60)));
  }

  @After
  public void tearDown() {
    if (previousAllowInternal == null) {
      System.clearProperty("tsunami.allowInternalConnections");
    } else {
      System.setProperty("tsunami.allowInternalConnections", previousAllowInternal);
    }
    executor.shutdownNow();
  }

  @Test
  public void metadata_returnsExpectedValues() {
    assertThat(tester.name()).isEqualTo("RdpCredentialTester");
    assertThat(tester.description()).isNotEmpty();
    assertThat(tester.batched()).isFalse();
    assertThat(tester.targetServiceName()).hasValue("ms-wbt-server");
    assertThat(tester.allowedCredentialTypes()).containsExactly(CredentialType.SERVICE_DEFAULT);
  }

  @Test
  public void canAccept_enforcesAllowListSslStrippingExclusionsAndUnidentifiedProbeCap()
      throws Exception {
    for (String svcName :
        ImmutableList.of(
            "ms-wbt-server",
            "ssl/ms-wbt-server",
            "rdp",
            "ssl/rdp",
            "ms-rdp",
            "rdp-tcp",
            "termsrv")) {
      NetworkService svc =
          NetworkService.newBuilder()
              .setNetworkEndpoint(forIpAndPort(LOOPBACK_HOST, 45678))
              .setTransportProtocol(TransportProtocol.TCP)
              .setServiceName(svcName)
              .build();
      assertThat(tester.canAccept(svc)).isTrue();
    }

    for (String unidentified :
        ImmutableList.of("", "tcpwrapped", "unknown", "ssl/unknown", "ssl/tcpwrapped")) {
      NetworkService onCustomPort =
          NetworkService.newBuilder()
              .setNetworkEndpoint(forIpAndPort(LOOPBACK_HOST, 3390))
              .setTransportProtocol(TransportProtocol.TCP)
              .setServiceName(unidentified)
              .build();
      assertThat(tester.canAccept(onCustomPort)).isTrue();
    }

    for (String nonRdp :
        ImmutableList.of(
            "ssh",
            "ssl/ssh",
            "mysql",
            "postgresql",
            "redis",
            "mongod",
            "ms-sql-s",
            "cassandra",
            "sip",
            "mqtt",
            "winrm",
            "dicom",
            "ajp13",
            "msrpc",
            "jetdirect",
            "dsc")) {
      NetworkService knownOther =
          NetworkService.newBuilder()
              .setNetworkEndpoint(forIpAndPort(LOOPBACK_HOST, 3389))
              .setTransportProtocol(TransportProtocol.TCP)
              .setServiceName(nonRdp)
              .build();
      assertThat(tester.canAccept(knownOther)).isFalse();
    }

    NetworkService webOn3389 =
        NetworkService.newBuilder()
            .setNetworkEndpoint(forIpAndPort(LOOPBACK_HOST, 3389))
            .setTransportProtocol(TransportProtocol.TCP)
            .setServiceName("radan-http")
            .build();
    assertThat(tester.canAccept(webOn3389)).isFalse();

    NetworkService udpRdp =
        NetworkService.newBuilder()
            .setNetworkEndpoint(forIpAndPort(LOOPBACK_HOST, 3389))
            .setTransportProtocol(TransportProtocol.UDP)
            .setServiceName("ms-wbt-server")
            .build();
    assertThat(tester.canAccept(udpRdp)).isFalse();

    NetworkService noPort =
        NetworkService.newBuilder()
            .setNetworkEndpoint(forIp(LOOPBACK_HOST))
            .setTransportProtocol(TransportProtocol.TCP)
            .setServiceName("ms-wbt-server")
            .build();
    assertThat(tester.canAccept(noPort)).isFalse();

    NetworkService emptyEndpoint =
        NetworkService.newBuilder()
            .setNetworkEndpoint(
                NetworkEndpoint.newBuilder().setPort(Port.newBuilder().setPortNumber(3389)))
            .setTransportProtocol(TransportProtocol.TCP)
            .setServiceName("ms-wbt-server")
            .build();
    assertThat(tester.canAccept(emptyEndpoint)).isFalse();

    NetworkService maxPort =
        NetworkService.newBuilder()
            .setNetworkEndpoint(forIpAndPort(LOOPBACK_HOST, 65535))
            .setTransportProtocol(TransportProtocol.TCP)
            .setServiceName("ms-wbt-server")
            .build();
    assertThat(tester.canAccept(maxPort)).isTrue();

    NetworkService outOfRangePort =
        NetworkService.newBuilder()
            .setNetworkEndpoint(
                forIp(LOOPBACK_HOST).toBuilder().setPort(Port.newBuilder().setPortNumber(65536)))
            .setTransportProtocol(TransportProtocol.TCP)
            .setServiceName("ms-wbt-server")
            .build();
    assertThat(tester.canAccept(outOfRangePort)).isFalse();

    // Excluded RDP target service rejects RDP while non-RDP exclusions still allow RDP.
    RdpCredentialTester excludedRdpTester =
        new RdpCredentialTester(
            new RdpCredentialClient(socketFactory, Duration.ofSeconds(2)),
            ImmutableList.of(TargetService.RDP),
            8);
    assertThat(excludedRdpTester.canAccept(maxPort)).isFalse();
    assertThat(
            excludedRdpTester.testValidCredentials(
                maxPort, ImmutableList.of(TestCredential.create("admin", Optional.of("password")))))
        .isEmpty();

    RdpCredentialTester excludedSshTester =
        new RdpCredentialTester(
            new RdpCredentialClient(socketFactory, Duration.ofSeconds(2)),
            ImmutableList.of(TargetService.SSH),
            8);
    assertThat(excludedSshTester.canAccept(maxPort)).isTrue();

    // Bounded unidentified fallback probes cap unidentified services without blocking explicit RDP.
    AtomicInteger rawConnects = new AtomicInteger();
    try (ServerSocket nonRdp = new ServerSocket(0, 16, LOOPBACK_ADDR)) {
      executor.execute(() -> {
        while (!nonRdp.isClosed()) {
          try (Socket sock = nonRdp.accept()) {
            rawConnects.incrementAndGet();
          } catch (IOException e) {
            break;
          }
        }
      });

      RdpCredentialTester boundedTester =
          new RdpCredentialTester(
              new RdpCredentialClient(socketFactory, Duration.ofSeconds(1)),
              ImmutableList.of(),
              /* maxUnidentifiedProbes= */ 2);
      ImmutableList<TestCredential> oneCred =
          ImmutableList.of(TestCredential.create("admin", Optional.of("password")));
      NetworkService unidentifiedSvc =
          NetworkService.newBuilder()
              .setNetworkEndpoint(forIpAndPort(LOOPBACK_HOST, nonRdp.getLocalPort()))
              .setTransportProtocol(TransportProtocol.TCP)
              .setServiceName("tcpwrapped")
              .build();
      NetworkService explicitRdpSvc =
          unidentifiedSvc.toBuilder().setServiceName("ms-wbt-server").build();

      assertThat(boundedTester.canAccept(unidentifiedSvc)).isTrue();
      assertThat(boundedTester.testValidCredentials(unidentifiedSvc, oneCred)).isEmpty();
      // Probing an explicit RDP service must not consume the unidentified-service budget.
      assertThat(boundedTester.testValidCredentials(explicitRdpSvc, oneCred)).isEmpty();
      assertThat(boundedTester.canAccept(unidentifiedSvc)).isTrue();
      assertThat(boundedTester.testValidCredentials(unidentifiedSvc, oneCred)).isEmpty();
      assertThat(boundedTester.canAccept(unidentifiedSvc)).isFalse();
      assertThat(boundedTester.testValidCredentials(unidentifiedSvc, oneCred)).isEmpty();
      assertThat(rawConnects.get()).isEqualTo(3);

      assertThat(boundedTester.canAccept(explicitRdpSvc)).isTrue();
      assertThat(boundedTester.testValidCredentials(explicitRdpSvc, oneCred)).isEmpty();
      assertThat(rawConnects.get()).isEqualTo(4);
    }
  }

  @Test
  public void testValidCredentials_skipsEmptyUserRandomizesCanaryAndSkipsMixedCaseLockedUsers()
      throws Exception {
    List<String> attemptedUsers = Collections.synchronizedList(new ArrayList<>());
    try (ServerSocket srv =
        startCredSspServer(
            ImmutableMap.of("admin", "password"),
            ImmutableMap.of("locked", 0xc0000234),
            attemptedUsers,
            /* expectedSpn= */ null)) {
      NetworkEndpoint ipAndBadHost =
          forIpAndHostname(LOOPBACK_HOST, "nonexistent.invalid").toBuilder()
              .setPort(Port.newBuilder().setPortNumber(srv.getLocalPort()))
              .build();
      NetworkService service =
          NetworkService.newBuilder()
              .setNetworkEndpoint(ipAndBadHost)
              .setTransportProtocol(TransportProtocol.TCP)
              .setServiceName("ms-wbt-server")
              .build();

      ImmutableList<TestCredential> creds =
          ImmutableList.of(
              TestCredential.create("", Optional.of("")),
              TestCredential.create("locked", Optional.of("")),
              TestCredential.create("Locked", Optional.of("p1")),
              TestCredential.create("LOCKED", Optional.of("p2")),
              TestCredential.create("admin", Optional.of("")),
              TestCredential.create("admin", Optional.of("password")),
              TestCredential.create("admin", Optional.of("123456")));

      ImmutableList<TestCredential> found = tester.testValidCredentials(service, creds);
      assertThat(found).containsExactly(TestCredential.create("admin", Optional.of("password")));

      assertThat(attemptedUsers).hasSize(4);
      String canary1 = attemptedUsers.get(0);
      assertThat(canary1).startsWith("tsunami-probe-");
      assertThat(canary1).hasLength(30);
      assertThat(attemptedUsers.subList(1, 4))
          .containsExactly("locked", "admin", "admin")
          .inOrder();
      assertThat(attemptedUsers).doesNotContain("");

      // Second invocation generates a distinct random canary and returns empty when none match.
      attemptedUsers.clear();
      assertThat(
              tester.testValidCredentials(
                  service,
                  ImmutableList.of(
                      TestCredential.create("admin", Optional.of("wrong1")),
                      TestCredential.create("guest", Optional.of("wrong2")))))
          .isEmpty();
      assertThat(attemptedUsers.get(0)).startsWith("tsunami-probe-");
      assertThat(attemptedUsers.get(0)).isNotEqualTo(canary1);

      assertThat(tester.testValidCredentials(service, ImmutableList.of())).isEmpty();
      NetworkService unsupportedUdp =
          service.toBuilder().setTransportProtocol(TransportProtocol.UDP).build();
      assertThat(tester.testValidCredentials(unsupportedUdp, creds)).isEmpty();
    }
  }

  @Test
  public void testValidCredentials_enforcesPerUserAttemptCapCaseInsensitively() throws Exception {
    List<String> attemptedUsers = Collections.synchronizedList(new ArrayList<>());
    try (ServerSocket srv =
        startCredSspServer(
            ImmutableMap.of("Administrator", "Pass4", "admin", "password"),
            ImmutableMap.of(),
            attemptedUsers,
            /* expectedSpn= */ null)) {
      NetworkService service =
          NetworkService.newBuilder()
              .setNetworkEndpoint(forIpAndPort(LOOPBACK_HOST, srv.getLocalPort()))
              .setTransportProtocol(TransportProtocol.TCP)
              .setServiceName("ms-wbt-server")
              .build();

      ImmutableList<TestCredential> creds =
          ImmutableList.of(
              TestCredential.create("Administrator", Optional.of("wrong1")),
              TestCredential.create("administrator", Optional.of("wrong2")),
              TestCredential.create("ADMINISTRATOR", Optional.of("wrong3")),
              TestCredential.create("Administrator", Optional.of("Pass4")),
              TestCredential.create("Administrator", Optional.of("Pass5")),
              TestCredential.create("admin", Optional.of("password")));

      ImmutableList<TestCredential> found = tester.testValidCredentials(service, creds);
      assertThat(found).containsExactly(TestCredential.create("admin", Optional.of("password")));
      // 1 canary + 3 Administrator attempts + 1 admin attempt = 5 total.
      assertThat(attemptedUsers).hasSize(5);
      assertThat(attemptedUsers.subList(1, 5))
          .containsExactly("Administrator", "administrator", "ADMINISTRATOR", "admin")
          .inOrder();
    }
  }

  @Test
  public void testValidCredentials_noAuthMode_testsEmptyUsernameAndReturnsFinding()
      throws Exception {
    AtomicInteger authChecks = new AtomicInteger();
    try (ServerSocket noAuthSrv = startNoAuthTlsServer(authChecks, /* succeedOnAttempt= */ 4)) {
      NetworkService service =
          NetworkService.newBuilder()
              .setNetworkEndpoint(forIpAndPort(LOOPBACK_HOST, noAuthSrv.getLocalPort()))
              .setTransportProtocol(TransportProtocol.TCP)
              .setServiceName("ms-wbt-server")
              .build();

      ImmutableList<TestCredential> creds =
          ImmutableList.of(
              TestCredential.create("", Optional.of("wrong1")),
              TestCredential.create("", Optional.of("wrong2")),
              TestCredential.create("", Optional.of("wrong3")),
              TestCredential.create("", Optional.of("")));

      ImmutableList<TestCredential> found = tester.testValidCredentials(service, creds);
      assertThat(found).containsExactly(TestCredential.create("", Optional.of("")));
    }
  }

  @Test
  public void testValidCredentials_unverifiableProbeAndMidLoopUnsupported_abortImmediately()
      throws Exception {
    // Case 1: Unverifiable probe (RDP_NEG_FAILURE) makes zero credential attempts.
    AtomicInteger negFailConnects = new AtomicInteger();
    try (ServerSocket negFail = new ServerSocket(0, 16, LOOPBACK_ADDR)) {
      executor.execute(() -> {
        while (!negFail.isClosed()) {
          try (Socket raw = negFail.accept()) {
            negFailConnects.incrementAndGet();
            raw.setSoTimeout(2000);
            readTpkt(raw.getInputStream());
            writeX224Confirm(raw.getOutputStream(), /* respType= */ 3, /* protocol= */ 2);
          } catch (IOException e) {
            break;
          }
        }
      });
      NetworkService svc =
          NetworkService.newBuilder()
              .setNetworkEndpoint(forIpAndPort(LOOPBACK_HOST, negFail.getLocalPort()))
              .setTransportProtocol(TransportProtocol.TCP)
              .setServiceName("ms-wbt-server")
              .build();
      assertThat(
              tester.testValidCredentials(
                  svc, ImmutableList.of(TestCredential.create("admin", Optional.of("password")))))
          .isEmpty();
      assertThat(negFailConnects.get()).isEqualTo(1);
    }

    // Case 2: Mid-loop AUTH_UNSUPPORTED aborts remaining credentials immediately.
    AtomicInteger connNum = new AtomicInteger();
    try (ServerSocket realRdp =
            startCredSspServer(
                ImmutableMap.of("admin", "password"), ImmutableMap.of(), null, null);
        ServerSocket proxy = new ServerSocket(0, 16, LOOPBACK_ADDR)) {
      executor.execute(() -> {
        while (!proxy.isClosed()) {
          try {
            Socket clientSock = proxy.accept();
            int idx = connNum.incrementAndGet();
            if (idx == 3) {
              // 3rd connection (2nd credential): return RDP_NEG_FAILURE -> AUTH_UNSUPPORTED.
              executor.execute(() -> {
                try (clientSock) {
                  clientSock.setSoTimeout(2000);
                  readTpkt(clientSock.getInputStream());
                  writeX224Confirm(clientSock.getOutputStream(), 3, 2);
                } catch (IOException ignored) {
                  // Expected on close.
                }
              });
              continue;
            }
            bridgeSocket(clientSock, realRdp.getLocalPort());
          } catch (IOException e) {
            break;
          }
        }
      });

      NetworkService svc =
          NetworkService.newBuilder()
              .setNetworkEndpoint(forIpAndPort(LOOPBACK_HOST, proxy.getLocalPort()))
              .setTransportProtocol(TransportProtocol.TCP)
              .setServiceName("ms-wbt-server")
              .build();
      ImmutableList<TestCredential> creds =
          ImmutableList.of(
              TestCredential.create("u1", Optional.of("wrong")),
              TestCredential.create("u2", Optional.of("wrong")),
              TestCredential.create("admin", Optional.of("password")));
      assertThat(tester.testValidCredentials(svc, creds)).isEmpty();
      // 1 probe + u1 (AUTH_FAILED) + u2 (AUTH_UNSUPPORTED) = 3 connections; admin is never tried.
      assertThat(connNum.get()).isEqualTo(3);
    }
  }

  @Test
  public void testValidCredentials_resetsConsecutiveTransportErrorsAfterAuthFailedOrLocked()
      throws Exception {
    AtomicInteger connNum = new AtomicInteger();
    try (ServerSocket realRdp =
            startCredSspServer(
                ImmutableMap.of("admin", "secret"),
                ImmutableMap.of("locked", 0xc0000234),
                null,
                null);
        ServerSocket proxy = new ServerSocket(0, 16, LOOPBACK_ADDR)) {
      executor.execute(() -> {
        while (!proxy.isClosed()) {
          try {
            Socket clientSock = proxy.accept();
            int idx = connNum.incrementAndGet();
            // Connections: 1=probe(ok), 2,3=drop, 4=AUTH_FAILED(ok), 5,6=drop,
            // 7=ACCOUNT_UNAVAILABLE(ok), 8,9=drop, 10=SUCCESS(ok).
            if (idx == 2 || idx == 3 || idx == 5 || idx == 6 || idx == 8 || idx == 9) {
              clientSock.close();
              continue;
            }
            bridgeSocket(clientSock, realRdp.getLocalPort());
          } catch (IOException e) {
            break;
          }
        }
      });

      NetworkService service =
          NetworkService.newBuilder()
              .setNetworkEndpoint(forIpAndPort(LOOPBACK_HOST, proxy.getLocalPort()))
              .setTransportProtocol(TransportProtocol.TCP)
              .setServiceName("ms-wbt-server")
              .build();

      ImmutableList<TestCredential> creds =
          ImmutableList.of(
              TestCredential.create("d1", Optional.of("p")),
              TestCredential.create("d2", Optional.of("p")),
              TestCredential.create("wrong", Optional.of("p")),
              TestCredential.create("d3", Optional.of("p")),
              TestCredential.create("d4", Optional.of("p")),
              TestCredential.create("locked", Optional.of("p")),
              TestCredential.create("d5", Optional.of("p")),
              TestCredential.create("d6", Optional.of("p")),
              TestCredential.create("admin", Optional.of("secret")));

      assertThat(tester.testValidCredentials(service, creds))
          .containsExactly(TestCredential.create("admin", Optional.of("secret")));
      assertThat(connNum.get()).isEqualTo(10);
    }
  }

  @Test
  public void testValidCredentials_hostnameEndpoint_pinsResolvedAddressAndPreservesHostForSniSpn()
      throws Exception {
    try (ServerSocket srv =
        startCredSspServerOnAddr(
            LOOPBACK_ADDR,
            ImmutableMap.of("Administrator", ""),
            ImmutableMap.of(),
            null,
            "TERMSRV/rdp-host.example")) {
      AtomicInteger hostResolves = new AtomicInteger();
      List<InetAddress> pinnedConnects = Collections.synchronizedList(new ArrayList<>());
      List<String> sniHosts = Collections.synchronizedList(new ArrayList<>());

      TsunamiSocketFactory pinningFactory =
          new TsunamiSocketFactory() {
            private Socket connectPinned(String host, int port, Duration timeout)
                throws IOException {
              if (!host.equals("rdp-host.example")) {
                return socketFactory.createSocket(host, port, timeout);
              }
              if (hostResolves.incrementAndGet() > 1) {
                throw new IOException("Unexpected DNS re-resolution after probe");
              }
              return socketFactory.createSocket(LOOPBACK_ADDR, port, timeout);
            }

            @Override
            public Socket createSocket(String host, int port) throws IOException {
              return connectPinned(host, port, Duration.ofSeconds(2));
            }

            @Override
            public Socket createSocket(String host, int port, Duration timeout) throws IOException {
              return connectPinned(host, port, timeout);
            }

            @Override
            public Socket createSocket(
                String host, int port, Duration connectTimeout, Duration readTimeout)
                throws IOException {
              return connectPinned(host, port, connectTimeout);
            }

            @Override
            public Socket createSocket(InetAddress address, int port) throws IOException {
              pinnedConnects.add(address);
              return socketFactory.createSocket(address, port);
            }

            @Override
            public Socket createSocket(InetAddress address, int port, Duration timeout)
                throws IOException {
              pinnedConnects.add(address);
              return socketFactory.createSocket(address, port, timeout);
            }

            @Override
            public Socket createSocket(
                InetAddress address, int port, Duration connectTimeout, Duration readTimeout)
                throws IOException {
              pinnedConnects.add(address);
              return socketFactory.createSocket(address, port, connectTimeout, readTimeout);
            }

            @Override
            public Socket createUnconnectedSocket() throws IOException {
              return socketFactory.createUnconnectedSocket();
            }

            @Override
            public SSLSocket createSslSocket(String host, int port) throws IOException {
              return socketFactory.createSslSocket(host, port);
            }

            @Override
            public SSLSocket createSslSocket(String host, int port, Duration timeout)
                throws IOException {
              return socketFactory.createSslSocket(host, port, timeout);
            }

            @Override
            public SSLSocket createSslSocket(
                String host, int port, Duration connectTimeout, Duration readTimeout)
                throws IOException {
              return socketFactory.createSslSocket(host, port, connectTimeout, readTimeout);
            }

            @Override
            public SSLSocket createSslSocket(InetAddress address, int port) throws IOException {
              return socketFactory.createSslSocket(address, port);
            }

            @Override
            public SSLSocket createSslSocket(InetAddress address, int port, Duration timeout)
                throws IOException {
              return socketFactory.createSslSocket(address, port, timeout);
            }

            @Override
            public SSLSocket createSslSocket(
                InetAddress address, int port, Duration connectTimeout, Duration readTimeout)
                throws IOException {
              return socketFactory.createSslSocket(address, port, connectTimeout, readTimeout);
            }

            @Override
            public SSLSocket wrapWithSsl(Socket socket, String host, int port, boolean autoClose)
                throws IOException {
              sniHosts.add(host);
              return socketFactory.wrapWithSsl(socket, host, port, autoClose);
            }

            @Override
            public Duration getDefaultConnectTimeout() {
              return socketFactory.getDefaultConnectTimeout();
            }

            @Override
            public Duration getDefaultReadTimeout() {
              return socketFactory.getDefaultReadTimeout();
            }
          };

      RdpCredentialTester hostTester =
          new RdpCredentialTester(new RdpCredentialClient(pinningFactory, Duration.ofSeconds(2)));
      NetworkService hostOnlyService =
          NetworkService.newBuilder()
              .setNetworkEndpoint(forHostnameAndPort("rdp-host.example", srv.getLocalPort()))
              .setTransportProtocol(TransportProtocol.TCP)
              .setServiceName("unknown")
              .build();
      assertThat(
              hostTester.testValidCredentials(
                  hostOnlyService,
                  ImmutableList.of(
                      TestCredential.create("Administrator", Optional.of("wrong")),
                      TestCredential.create("Administrator", Optional.empty()))))
          .containsExactly(TestCredential.create("Administrator", Optional.empty()));

      assertThat(hostResolves.get()).isEqualTo(1);
      assertThat(pinnedConnects).containsExactly(LOOPBACK_ADDR, LOOPBACK_ADDR);
      assertThat(sniHosts)
          .containsExactly("rdp-host.example", "rdp-host.example", "rdp-host.example");
    }
  }

  @Test
  public void testValidCredentials_stopsAfterMaxConsecutiveTransportFailures() throws Exception {
    AtomicInteger connections = new AtomicInteger();
    try (ServerSocket realRdp =
            startCredSspServer(ImmutableMap.of("admin", "secret"), ImmutableMap.of(), null, null);
        ServerSocket proxy = new ServerSocket(0, 16, LOOPBACK_ADDR)) {
      executor.execute(() -> {
        while (!proxy.isClosed()) {
          try {
            Socket client = proxy.accept();
            if (connections.incrementAndGet() > 1) {
              client.close();
              continue;
            }
            bridgeSocket(client, realRdp.getLocalPort());
          } catch (IOException e) {
            break;
          }
        }
      });

      NetworkService service =
          NetworkService.newBuilder()
              .setNetworkEndpoint(forIpAndPort(LOOPBACK_HOST, proxy.getLocalPort()))
              .setTransportProtocol(TransportProtocol.TCP)
              .setServiceName("ms-wbt-server")
              .build();

      ImmutableList<TestCredential> creds =
          ImmutableList.of(
              TestCredential.create("u1", Optional.of("p1")),
              TestCredential.create("u2", Optional.of("p2")),
              TestCredential.create("u3", Optional.of("p3")),
              TestCredential.create("u4", Optional.of("p4")),
              TestCredential.create("u5", Optional.of("p5")));

      assertThat(tester.testValidCredentials(service, creds)).isEmpty();
      // 1 probe + 3 consecutive transport errors = 4 connections total.
      assertThat(connections.get()).isEqualTo(4);
    }
  }

  private void bridgeSocket(Socket client, int upstreamPort) {
    executor.execute(() -> {
      try (client;
          Socket upstream = new Socket(LOOPBACK_HOST, upstreamPort)) {
        Thread t =
            new Thread(() -> {
              try {
                client.getInputStream().transferTo(upstream.getOutputStream());
              } catch (IOException ignored) {
                // Expected when downstream or upstream closes half-duplex stream.
              }
            });
        t.start();
        upstream.getInputStream().transferTo(client.getOutputStream());
        t.join(2000);
      } catch (InterruptedException e) {
        Thread.currentThread().interrupt();
      } catch (IOException ignored) {
        // Expected when test tears down proxy sockets.
      }
    });
  }

  // --- Minimal CredSSP and non-NLA TLS test server helpers ---

  private ServerSocket startCredSspServer(
      ImmutableMap<String, String> validCreds,
      ImmutableMap<String, Integer> errorCodes,
      List<String> attemptedUsers,
      String expectedSpn)
      throws IOException {
    return startCredSspServerOnAddr(
        LOOPBACK_ADDR, validCreds, errorCodes, attemptedUsers, expectedSpn);
  }

  private ServerSocket startCredSspServerOnAddr(
      InetAddress bindAddr,
      ImmutableMap<String, String> validCreds,
      ImmutableMap<String, Integer> errorCodes,
      List<String> attemptedUsers,
      String expectedSpn)
      throws IOException {
    ServerSocket serverSocket = new ServerSocket(0, 16, bindAddr);
    executor.execute(() -> {
      while (!serverSocket.isClosed()) {
        try {
          Socket raw = serverSocket.accept();
          executor.execute(() -> {
            try (raw) {
              raw.setSoTimeout(3000);
              readTpkt(raw.getInputStream());
              writeX224Confirm(raw.getOutputStream(), 2, 2);

              try (SSLSocket ssl =
                  (SSLSocket)
                      serverSslContext
                          .getSocketFactory()
                          .createSocket(raw, LOOPBACK_HOST, raw.getPort(), true)) {
                ssl.setUseClientMode(false);
                ssl.startHandshake();
                InputStream in = ssl.getInputStream();
                OutputStream out = ssl.getOutputStream();
                readDer(in);

                byte[] srvChal = new byte[] {1, 2, 3, 4, 5, 6, 7, 8};
                ByteBuffer ti = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN);
                ti.putShort((short) 7).putShort((short) 8).putLong(133500000000000000L).putInt(0);
                ByteBuffer chal = ByteBuffer.allocate(72).order(ByteOrder.LITTLE_ENDIAN);
                chal.put("NTLMSSP\0".getBytes(US_ASCII)).putInt(2);
                chal.position(20);
                chal.putInt(0x60088235).put(srvChal);
                chal.position(40);
                chal.putShort((short) 16).putShort((short) 16).putInt(56);
                chal.position(56);
                chal.put(ti.array());

                byte[] tsChal =
                    tlv(
                        0x30,
                        concat(
                            tlv(0xa0, tlv(0x02, new byte[] {6})),
                            tlv(0xa1, tlv(0x30, tlv(0x30, tlv(0xa0, tlv(0x04, chal.array())))))));
                out.write(tsChal);
                out.flush();

                byte[] rawAuth = readDer(in);
                byte[][] parsed = parseAuthAndNonce(rawAuth);
                byte[] authMsg = parsed[0];
                byte[] nonce = parsed[1];
                ByteBuffer ab = ByteBuffer.wrap(authMsg).order(ByteOrder.LITTLE_ENDIAN);
                byte[] ntResp = secBuf(authMsg, ab, 20);
                String domain = new String(secBuf(authMsg, ab, 28), UTF_16LE);
                String user = new String(secBuf(authMsg, ab, 36), UTF_16LE);
                byte[] encKey = secBuf(authMsg, ab, 52);

                if (attemptedUsers != null) {
                  attemptedUsers.add(user);
                }
                if (expectedSpn != null
                    && !avPairsContain(ntResp, 0x0009, expectedSpn.getBytes(UTF_16LE))) {
                  return;
                }
                String lowerUser = user.toLowerCase(Locale.ROOT);
                if (errorCodes.containsKey(lowerUser)) {
                  byte[] cb =
                      ByteBuffer.allocate(5)
                          .put((byte) 0)
                          .putInt(errorCodes.get(lowerUser))
                          .array();
                  out.write(
                      tlv(
                          0x30,
                          concat(tlv(0xa0, tlv(0x02, new byte[] {6})), tlv(0xa4, tlv(0x02, cb)))));
                  out.flush();
                  return;
                }
                String wantPass = validCreds.get(user);
                if (wantPass == null || ntResp.length < 16) {
                  return;
                }
                byte[] ntHash = md4(wantPass.getBytes(UTF_16LE));
                byte[] rk =
                    hmacMd5(ntHash, (user.toUpperCase(Locale.ROOT) + domain).getBytes(UTF_16LE));
                byte[] ntProof = Arrays.copyOf(ntResp, 16);
                byte[] wantProof =
                    hmacMd5(rk, srvChal, Arrays.copyOfRange(ntResp, 16, ntResp.length));
                if (!MessageDigest.isEqual(ntProof, wantProof)) {
                  return;
                }
                byte[] sbk = hmacMd5(rk, ntProof);
                byte[] expKey = rc4Xor(sbk, encKey, new int[2], new byte[256], true);
                byte[] sSign =
                    MessageDigest.getInstance("MD5")
                        .digest(
                            concat(
                                expKey,
                                "session key to server-to-client signing key magic constant\0"
                                    .getBytes(US_ASCII)));
                byte[] sSeal =
                    MessageDigest.getInstance("MD5")
                        .digest(
                            concat(
                                expKey,
                                "session key to server-to-client sealing key magic constant\0"
                                    .getBytes(US_ASCII)));
                byte[] plain =
                    MessageDigest.getInstance("SHA-256")
                        .digest(
                            concat(
                                "CredSSP Server-To-Client Binding Hash\0".getBytes(US_ASCII),
                                nonce,
                                serverSubjectPublicKey));
                int[] ij = new int[2];
                byte[] st = new byte[256];
                byte[] ct = rc4Xor(sSeal, plain, ij, st, true);
                byte[] mac = Arrays.copyOf(hmacMd5(sSign, new byte[4], plain), 8);
                byte[] chk = rc4Xor(sSeal, mac, ij, st, false);
                ByteBuffer sealed =
                    ByteBuffer.allocate(16 + ct.length).order(ByteOrder.LITTLE_ENDIAN);
                sealed.putInt(1).put(chk).putInt(0).put(ct);
                out.write(
                    tlv(
                        0x30,
                        concat(
                            tlv(0xa0, tlv(0x02, new byte[] {6})),
                            tlv(0xa3, tlv(0x04, sealed.array())))));
                out.flush();
              }
            } catch (Exception ignored) {
              // Expected when client closes connection after probe or failed auth.
            }
          });
        } catch (IOException e) {
          break;
        }
      }
    });
    return serverSocket;
  }

  private ServerSocket startNoAuthTlsServer(AtomicInteger connCounter, int succeedOnAttempt)
      throws IOException {
    ServerSocket serverSocket = new ServerSocket(0, 16, LOOPBACK_ADDR);
    executor.execute(() -> {
      while (!serverSocket.isClosed()) {
        try {
          Socket raw = serverSocket.accept();
          int n = connCounter.incrementAndGet();
          executor.execute(() -> {
            try (raw) {
              raw.setSoTimeout(2000);
              readTpkt(raw.getInputStream());
              writeX224Confirm(raw.getOutputStream(), 2, 1); // PROTOCOL_SSL
              try (SSLSocket ssl =
                  (SSLSocket)
                      serverSslContext
                          .getSocketFactory()
                          .createSocket(raw, LOOPBACK_HOST, raw.getPort(), true)) {
                ssl.setUseClientMode(false);
                ssl.startHandshake();
                InputStream in = ssl.getInputStream();
                OutputStream out = ssl.getOutputStream();

                readTpkt(in);
                writeX224Data(
                    out,
                    new byte[] {0x7f, 0x66, 0x08, 0x03, 0x0c, 0x08, 0x00, (byte) 0xed, 0x03, 0, 0});
                readTpkt(in);
                readTpkt(in);
                writeX224Data(out, new byte[] {0x2e, 0x00, 0x00, 0x03});
                for (int i = 0; i < 2; i++) {
                  readTpkt(in);
                  writeX224Data(
                      out,
                      new byte[] {0x3e, 0x00, 0x00, 0x03, 0x03, (byte) 0xed, 0x03, (byte) 0xed});
                }
                readTpkt(in); // ClientInfo PDU

                ByteBuffer da = ByteBuffer.allocate(140).order(ByteOrder.LITTLE_ENDIAN);
                da.putShort((short) 140)
                    .putShort((short) 0x0011)
                    .putShort((short) 1002)
                    .putInt(0x103ec);
                sendMcsIndication(out, da.array());
                for (int i = 0; i < 5; i++) {
                  readTpkt(in);
                }

                // Connection 1 is probe (must return SAVE_SESSION_INFO to enter NO_AUTH);
                // connections 2..succeedOnAttempt close (AUTH_FAILED), and connection
                // succeedOnAttempt + 1 returns SAVE_SESSION_INFO (SUCCESS).
                if (n == 1 || n == succeedOnAttempt + 1) {
                  ByteBuffer ssi = ByteBuffer.allocate(22).order(ByteOrder.LITTLE_ENDIAN);
                  ssi.putShort((short) 22)
                      .putShort((short) 0x0017)
                      .putShort((short) 1002)
                      .putInt(0x103ec);
                  ssi.put(14, (byte) 0x26);
                  ssi.putInt(18, 0x02);
                  sendMcsIndication(out, ssi.array());
                }
              }
            } catch (Exception ignored) {
              // Expected on probe/attempt teardown.
            }
          });
        } catch (IOException e) {
          break;
        }
      }
    });
    return serverSocket;
  }

  private static void writeX224Confirm(OutputStream out, int respType, int protocol)
      throws IOException {
    ByteBuffer cc = ByteBuffer.allocate(19).order(ByteOrder.BIG_ENDIAN);
    cc.put((byte) 3)
        .put((byte) 0)
        .putShort((short) 19)
        .put((byte) 14)
        .put((byte) 0xd0)
        .put(new byte[5]);
    ByteBuffer neg = ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN);
    neg.put((byte) respType).put((byte) 0).putShort((short) 8).putInt(protocol);
    cc.put(neg.array());
    out.write(cc.array());
    out.flush();
  }

  private static void writeX224Data(OutputStream out, byte[] data) throws IOException {
    int len = 7 + data.length;
    ByteBuffer pkt = ByteBuffer.allocate(len).order(ByteOrder.BIG_ENDIAN);
    pkt.put((byte) 3)
        .put((byte) 0)
        .putShort((short) len)
        .put((byte) 2)
        .put((byte) 0xf0)
        .put((byte) 0x80)
        .put(data);
    out.write(pkt.array());
    out.flush();
  }

  private static void sendMcsIndication(OutputStream out, byte[] payload) throws IOException {
    byte[] perLen =
        payload.length < 0x80
            ? new byte[] {(byte) payload.length}
            : new byte[] {(byte) (0x80 | (payload.length >> 8)), (byte) payload.length};
    ByteBuffer b =
        ByteBuffer.allocate(6 + perLen.length + payload.length).order(ByteOrder.BIG_ENDIAN);
    b.put((byte) 0x68)
        .putShort((short) 1)
        .putShort((short) 1005)
        .put((byte) 0x70)
        .put(perLen)
        .put(payload);
    writeX224Data(out, b.array());
  }

  private static boolean avPairsContain(byte[] ntResp, int wantId, byte[] wantVal) {
    if (ntResp.length < 44) {
      return false;
    }
    ByteBuffer b = ByteBuffer.wrap(ntResp, 44, ntResp.length - 44).order(ByteOrder.LITTLE_ENDIAN);
    while (b.remaining() >= 4) {
      int id = b.getShort() & 0xffff;
      int len = b.getShort() & 0xffff;
      if (len > b.remaining()) {
        return false;
      }
      byte[] v = new byte[len];
      b.get(v);
      if (id == 0) {
        return false;
      }
      if (id == wantId && Arrays.equals(v, wantVal)) {
        return true;
      }
    }
    return false;
  }

  private static byte[] readExact(InputStream in, int n) throws IOException {
    byte[] b = new byte[n];
    int p = 0;
    while (p < n) {
      int r = in.read(b, p, n - p);
      if (r < 0) {
        throw new IOException("EOF");
      }
      p += r;
    }
    return b;
  }

  @CanIgnoreReturnValue
  private static byte[] readTpkt(InputStream in) throws IOException {
    byte[] h = readExact(in, 4);
    int l = ((h[2] & 0xff) << 8) | (h[3] & 0xff);
    return readExact(in, l - 4);
  }

  @CanIgnoreReturnValue
  private static byte[] readDer(InputStream in) throws IOException {
    byte[] h = readExact(in, 2);
    int l0 = h[1] & 0xff;
    if (l0 < 0x80) {
      return concat(h, readExact(in, l0));
    }
    int nb = l0 & 0x7f;
    byte[] ex = readExact(in, nb);
    int len = 0;
    for (byte b : ex) {
      len = (len << 8) | (b & 0xff);
    }
    return concat(h, ex, readExact(in, len));
  }

  private static byte[][] parseAuthAndNonce(byte[] raw) {
    int[] pos = {0};
    byte[] body = readTlv(raw, pos);
    byte[] auth = new byte[0];
    byte[] nonce = new byte[0];
    int[] bp = {0};
    while (bp[0] < body.length) {
      int tag = body[bp[0]] & 0xff;
      byte[] v = readTlv(body, bp);
      if (tag == 0xa1) {
        byte[] seq = readTlv(v, new int[] {0});
        byte[] item = readTlv(seq, new int[] {0});
        byte[] c0 = readTlv(item, new int[] {0});
        auth = readTlv(c0, new int[] {0});
      } else if (tag == 0xa5) {
        nonce = readTlv(v, new int[] {0});
      }
    }
    return new byte[][] {auth, nonce};
  }

  @CanIgnoreReturnValue
  private static byte[] readTlv(byte[] d, int[] pos) {
    int off = pos[0] + 1;
    int l0 = d[off++] & 0xff;
    int len = l0;
    if (l0 >= 0x80) {
      int n = l0 & 0x7f;
      len = 0;
      for (int i = 0; i < n; i++) {
        len = (len << 8) | (d[off++] & 0xff);
      }
    }
    pos[0] = off + len;
    return Arrays.copyOfRange(d, off, off + len);
  }

  private static byte[] tlv(int tag, byte[] v) {
    byte[] lb;
    if (v.length < 0x80) {
      lb = new byte[] {(byte) v.length};
    } else if (v.length <= 0xff) {
      lb = new byte[] {(byte) 0x81, (byte) v.length};
    } else {
      lb = new byte[] {(byte) 0x82, (byte) (v.length >> 8), (byte) v.length};
    }
    return concat(new byte[] {(byte) tag}, lb, v);
  }

  private static byte[] secBuf(byte[] full, ByteBuffer b, int off) {
    int l = b.getShort(off) & 0xffff;
    int o = b.getInt(off + 4);
    return Arrays.copyOfRange(full, o, o + l);
  }

  private static byte[] hmacMd5(byte[] key, byte[]... parts) throws GeneralSecurityException {
    Mac m = Mac.getInstance("HmacMD5");
    m.init(new SecretKeySpec(key, "HmacMD5"));
    for (byte[] p : parts) {
      m.update(p);
    }
    return m.doFinal();
  }

  private static byte[] md4(byte[] data) {
    long bits = ((long) data.length) * 8L;
    int pad = (56 - ((data.length + 1) % 64) + 64) % 64;
    byte[] msg = Arrays.copyOf(data, data.length + 1 + pad + 8);
    msg[data.length] = (byte) 0x80;
    ByteBuffer.wrap(msg, msg.length - 8, 8).order(ByteOrder.LITTLE_ENDIAN).putLong(bits);
    int a = 0x67452301;
    int b = 0xefcdab89;
    int c = 0x98badcfe;
    int d = 0x10325476;
    int[] s1 = {3, 7, 11, 19};
    int[] s2 = {3, 5, 9, 13};
    int[] s3 = {3, 9, 11, 15};
    int[] ord = {0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15};
    int[] x = new int[16];
    for (int off = 0; off < msg.length; off += 64) {
      ByteBuffer blk = ByteBuffer.wrap(msg, off, 64).order(ByteOrder.LITTLE_ENDIAN);
      for (int i = 0; i < 16; i++) {
        x[i] = blk.getInt();
      }
      int aa = a;
      int bb = b;
      int cc = c;
      int dd = d;
      for (int k = 0; k < 16; k++) {
        a = Integer.rotateLeft(a + ((b & c) | (~b & d)) + x[k], s1[k % 4]);
        int t = d;
        d = c;
        c = b;
        b = a;
        a = t;
      }
      for (int k = 0; k < 16; k++) {
        int idx = (k % 4) * 4 + (k / 4);
        a = Integer.rotateLeft(a + ((b & c) | (b & d) | (c & d)) + x[idx] + 0x5a827999, s2[k % 4]);
        int t = d;
        d = c;
        c = b;
        b = a;
        a = t;
      }
      for (int k = 0; k < 16; k++) {
        a = Integer.rotateLeft(a + (b ^ c ^ d) + x[ord[k]] + 0x6ed9eba1, s3[k % 4]);
        int t = d;
        d = c;
        c = b;
        b = a;
        a = t;
      }
      a += aa;
      b += bb;
      c += cc;
      d += dd;
    }
    return ByteBuffer.allocate(16)
        .order(ByteOrder.LITTLE_ENDIAN)
        .putInt(a)
        .putInt(b)
        .putInt(c)
        .putInt(d)
        .array();
  }

  private static byte[] rc4Xor(byte[] key, byte[] src, int[] ij, byte[] st, boolean init) {
    if (init) {
      for (int i = 0; i < 256; i++) {
        st[i] = (byte) i;
      }
      int j = 0;
      for (int i = 0; i < 256; i++) {
        j = (j + (st[i] & 0xff) + (key[i % key.length] & 0xff)) & 0xff;
        byte t = st[i];
        st[i] = st[j];
        st[j] = t;
      }
    }
    byte[] dst = new byte[src.length];
    int x = ij[0];
    int y = ij[1];
    for (int k = 0; k < src.length; k++) {
      x = (x + 1) & 0xff;
      y = (y + (st[x] & 0xff)) & 0xff;
      byte t = st[x];
      st[x] = st[y];
      st[y] = t;
      dst[k] = (byte) (src[k] ^ (st[((st[x] & 0xff) + (st[y] & 0xff)) & 0xff] & 0xff));
    }
    ij[0] = x;
    ij[1] = y;
    return dst;
  }

  private static byte[] concat(byte[]... arrs) {
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    for (byte[] a : arrs) {
      out.write(a, 0, a.length);
    }
    return out.toByteArray();
  }

  private static SSLSocketFactory createTrustAllClientSslSocketFactory()
      throws GeneralSecurityException {
    TrustManager trustAll =
        new X509TrustManager() {
          @Override
          public void checkClientTrusted(X509Certificate[] chain, String authType) {}

          @Override
          public void checkServerTrusted(X509Certificate[] chain, String authType) {}

          @Override
          public X509Certificate[] getAcceptedIssuers() {
            return new X509Certificate[0];
          }
        };
    SSLContext ctx = SSLContext.getInstance("TLS");
    ctx.init(null, new TrustManager[] {trustAll}, new SecureRandom());
    return ctx.getSocketFactory();
  }

  private static final class GeneratedIdentity {
    final SSLContext sslContext;
    final byte[] subjectPublicKey;

    GeneratedIdentity(SSLContext sslContext, byte[] subjectPublicKey) {
      this.sslContext = sslContext;
      this.subjectPublicKey = subjectPublicKey;
    }
  }

  private static GeneratedIdentity generateSelfSignedIdentity() throws Exception {
    KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
    kpg.initialize(new ECGenParameterSpec("secp256r1"));
    KeyPair kp = kpg.generateKeyPair();

    byte[] sigAlg =
        tlv(
            0x30,
            tlv(0x06, new byte[] {0x2a, (byte) 0x86, 0x48, (byte) 0xce, 0x3d, 0x04, 0x03, 0x02}));
    byte[] cn =
        tlv(
            0x31,
            tlv(
                0x30,
                concat(
                    tlv(0x06, new byte[] {0x55, 0x04, 0x03}),
                    tlv(0x0c, "rdp-tester.local".getBytes(US_ASCII)))));
    byte[] dn = tlv(0x30, cn);
    byte[] validity =
        tlv(
            0x30,
            concat(
                tlv(0x17, "250101000000Z".getBytes(US_ASCII)),
                tlv(0x17, "350101000000Z".getBytes(US_ASCII))));
    byte[] spki = kp.getPublic().getEncoded();
    byte[] tbs =
        tlv(
            0x30,
            concat(
                tlv(0xa0, tlv(0x02, new byte[] {2})),
                tlv(0x02, new byte[] {1}),
                sigAlg,
                dn,
                validity,
                dn,
                spki));

    Signature signer = Signature.getInstance("SHA256withECDSA");
    signer.initSign(kp.getPrivate());
    signer.update(tbs);
    byte[] sigBytes = signer.sign();
    byte[] sigBitString = new byte[1 + sigBytes.length];
    System.arraycopy(sigBytes, 0, sigBitString, 1, sigBytes.length);
    byte[] certDer = tlv(0x30, concat(tbs, sigAlg, tlv(0x03, sigBitString)));

    X509Certificate cert =
        (X509Certificate)
            CertificateFactory.getInstance("X.509")
                .generateCertificate(new ByteArrayInputStream(certDer));
    char[] pw = "test".toCharArray();
    KeyStore ks = KeyStore.getInstance("PKCS12");
    ks.load(null, pw);
    ks.setKeyEntry("s", kp.getPrivate(), pw, new Certificate[] {cert});
    KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
    kmf.init(ks, pw);
    SSLContext ctx = SSLContext.getInstance("TLS");
    ctx.init(kmf.getKeyManagers(), null, new SecureRandom());

    int[] p0 = {0};
    byte[] spkiBody = readTlv(spki, p0);
    int[] p1 = {0};
    readTlv(spkiBody, p1);
    byte[] bs = readTlv(spkiBody, p1);
    return new GeneratedIdentity(ctx, Arrays.copyOfRange(bs, 1, bs.length));
  }
}
