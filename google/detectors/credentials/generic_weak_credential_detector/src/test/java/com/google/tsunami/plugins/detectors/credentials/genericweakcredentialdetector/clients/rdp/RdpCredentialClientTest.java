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
package com.google.tsunami.plugins.detectors.credentials.genericweakcredentialdetector.clients.rdp;

import static com.google.common.truth.Truth.assertThat;
import static java.nio.charset.StandardCharsets.US_ASCII;
import static java.nio.charset.StandardCharsets.UTF_16LE;
import static org.junit.Assert.assertThrows;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.google.common.collect.ImmutableMap;
import com.google.common.io.BaseEncoding;
import com.google.errorprone.annotations.CanIgnoreReturnValue;
import com.google.tsunami.common.net.socket.DefaultTsunamiSocketFactory;
import com.google.tsunami.common.net.socket.TsunamiSocketFactory;
import com.google.tsunami.plugins.detectors.credentials.genericweakcredentialdetector.clients.rdp.RdpCredentialClient.AttemptResult;
import com.google.tsunami.plugins.detectors.credentials.genericweakcredentialdetector.clients.rdp.RdpCredentialClient.AuthMode;
import com.google.tsunami.plugins.detectors.credentials.genericweakcredentialdetector.clients.rdp.RdpCredentialClient.ProbeOutcome;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.time.Duration;
import java.util.Arrays;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import javax.net.SocketFactory;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;
import org.junit.After;
import org.junit.Before;
import org.junit.BeforeClass;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.JUnit4;

/** Unit tests for {@link RdpCredentialClient} and {@link RdpNtlmCredSsp}. */
@RunWith(JUnit4.class)
public final class RdpCredentialClientTest {
  private static final InetAddress LOOPBACK_ADDR = createLoopbackAddress();
  private static final String LOOPBACK_HOST = LOOPBACK_ADDR.getHostAddress();
  private static final int NON_DEFAULT_IO_CHANNEL = 1005;

  private static final byte[] oidEcdsaSha256 =
      new byte[] {0x2a, (byte) 0x86, 0x48, (byte) 0xce, 0x3d, 0x04, 0x03, 0x02};
  private static final byte[] oidEcdsaSha384 =
      new byte[] {0x2a, (byte) 0x86, 0x48, (byte) 0xce, 0x3d, 0x04, 0x03, 0x03};
  private static final byte[] oidEcdsaSha512 =
      new byte[] {0x2a, (byte) 0x86, 0x48, (byte) 0xce, 0x3d, 0x04, 0x03, 0x04};
  private static final byte[] ntlmsspOidTlv =
      new byte[] {0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, (byte) 0x82, 0x37, 0x02, 0x02, 0x0a};
  private static final byte[] spnegoMechListDer = testDerTlv(0x30, ntlmsspOidTlv);

  private static GeneratedTlsIdentity defaultIdentity;
  private static SSLSocketFactory clientSslSocketFactory;

  private String previousAllowInternal;
  private ExecutorService executor;
  private TsunamiSocketFactory socketFactory;
  private RdpCredentialClient client;

  private static InetAddress createLoopbackAddress() {
    try {
      return InetAddress.getByAddress(new byte[] {127, 0, 0, 1});
    } catch (IOException e) {
      throw new AssertionError(e);
    }
  }

  @BeforeClass
  public static void setUpClass() throws Exception {
    defaultIdentity =
        generateSelfSignedEcIdentity("secp256r1", "SHA256withECDSA", oidEcdsaSha256, true);
    clientSslSocketFactory = createTrustAllClientSslSocketFactory();
  }

  @Before
  public void setUp() {
    previousAllowInternal = System.getProperty("tsunami.allowInternalConnections");
    System.setProperty("tsunami.allowInternalConnections", "true");
    executor = Executors.newCachedThreadPool();

    socketFactory =
        new DefaultTsunamiSocketFactory(
            SocketFactory.getDefault(),
            clientSslSocketFactory,
            Duration.ofSeconds(2),
            Duration.ofSeconds(2));
    client = new RdpCredentialClient(socketFactory, Duration.ofSeconds(2), Duration.ofMillis(60));
  }

  @After
  public void tearDown() {
    executor.shutdownNow();
    try {
      executor.awaitTermination(5, TimeUnit.SECONDS);
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
    } finally {
      if (previousAllowInternal == null) {
        System.clearProperty("tsunami.allowInternalConnections");
      } else {
        System.setProperty("tsunami.allowInternalConnections", previousAllowInternal);
      }
    }
  }

  @Test
  public void constructor_validatesPositiveIntMillisecondDurations() {
    assertThrows(
        IllegalArgumentException.class,
        () -> new RdpCredentialClient(socketFactory, Duration.ZERO));
    assertThrows(
        IllegalArgumentException.class,
        () -> new RdpCredentialClient(socketFactory, Duration.ofMillis(-1)));
    assertThrows(
        IllegalArgumentException.class,
        () ->
            new RdpCredentialClient(
                socketFactory, Duration.ofMillis((long) Integer.MAX_VALUE + 1)));
    assertThrows(
        IllegalArgumentException.class,
        () -> new RdpCredentialClient(socketFactory, Duration.ofSeconds(1), Duration.ZERO));
    assertThrows(
        IllegalArgumentException.class,
        () -> new RdpCredentialClient(socketFactory, Duration.ofSeconds(1), Duration.ofMillis(-5)));
    assertThrows(
        IllegalArgumentException.class,
        () ->
            new RdpCredentialClient(
                socketFactory,
                Duration.ofSeconds(1),
                Duration.ofMillis((long) Integer.MAX_VALUE + 1)));

    // Boundary values (1ms and Integer.MAX_VALUE ms) succeed.
    assertThat(
            new RdpCredentialClient(
                socketFactory, Duration.ofMillis(Integer.MAX_VALUE), Duration.ofMillis(1)))
        .isNotNull();
    assertThat(
            new RdpCredentialClient(
                socketFactory, Duration.ofMillis(1), Duration.ofMillis(Integer.MAX_VALUE)))
        .isNotNull();
  }

  @Test
  public void md4AndCertHelpers_matchIndependentVectorsAndX509Versions() throws Exception {
    assertThat(BaseEncoding.base16().lowerCase().encode(RdpNtlmCredSsp.md4("".getBytes(UTF_16LE))))
        .isEqualTo("31d6cfe0d16ae931b73c59d7e0c089c0");
    assertThat(
            BaseEncoding.base16()
                .lowerCase()
                .encode(RdpNtlmCredSsp.md4("password".getBytes(UTF_16LE))))
        .isEqualTo("8846f7eaee8fb117ad06bdd830b7586c");

    assertThat(RdpNtlmCredSsp.extractSubjectPublicKey(defaultIdentity.certDer))
        .isEqualTo(defaultIdentity.subjectPublicKey);
    GeneratedTlsIdentity v1Identity =
        generateSelfSignedEcIdentity("secp256r1", "SHA256withECDSA", oidEcdsaSha256, false);
    assertThat(RdpNtlmCredSsp.extractSubjectPublicKey(v1Identity.certDer))
        .isEqualTo(v1Identity.subjectPublicKey);

    assertThat(
            RdpNtlmCredSsp.computeTlsChannelBindingsHash(
                defaultIdentity.certificate, defaultIdentity.certDer))
        .isEqualTo(computeExpectedCbt(defaultIdentity.certDer, "SHA-256"));
    Certificate nonX509 =
        new Certificate("CUSTOM") {
          @Override
          public byte[] getEncoded() {
            return defaultIdentity.certDer;
          }

          @Override
          public void verify(PublicKey key) {}

          @Override
          public void verify(PublicKey key, String sigProvider) {}

          @Override
          public String toString() {
            return "custom";
          }

          @Override
          public PublicKey getPublicKey() {
            return defaultIdentity.certificate.getPublicKey();
          }
        };
    assertThat(RdpNtlmCredSsp.computeTlsChannelBindingsHash(nonX509, defaultIdentity.certDer))
        .isEqualTo(computeExpectedCbt(defaultIdentity.certDer, "SHA-256"));
  }

  @Test
  public void probeAndAuthenticate_credSspV6WeakAndEmptyPasswords_verifiesMicPubKeyAuthAndDomain()
      throws Exception {
    CredSspServerOptions opts = new CredSspServerOptions();
    opts.version = 6;
    opts.expectedDomain = "";
    opts.validCredentials = ImmutableMap.of("admin", "password", "Administrator", "");

    try (ServerSocket server = startFakeCredSspServer(opts)) {
      int port = server.getLocalPort();
      ProbeOutcome probe = client.probe(LOOPBACK_HOST, port, "canary", "invalid");
      assertThat(probe.isVerifiable()).isTrue();
      assertThat(probe.mode()).isEqualTo(AuthMode.CREDSSP);
      assertThat(probe.resolvedAddress()).hasValue(LOOPBACK_ADDR);

      assertThat(client.authenticate(LOOPBACK_HOST, port, AuthMode.CREDSSP, "admin", "wrong"))
          .isEqualTo(AttemptResult.AUTH_FAILED);
      assertThat(client.authenticate(LOOPBACK_HOST, port, AuthMode.CREDSSP, "admin", "password"))
          .isEqualTo(AttemptResult.SUCCESS);
      assertThat(client.authenticate(LOOPBACK_HOST, port, AuthMode.CREDSSP, ".\\admin", "password"))
          .isEqualTo(AttemptResult.SUCCESS);
      assertThat(
              client.authenticate(
                  LOOPBACK_HOST, port, AuthMode.CREDSSP, "WRONG\\admin", "password"))
          .isEqualTo(AttemptResult.AUTH_FAILED);
      assertThat(client.authenticate(LOOPBACK_HOST, port, AuthMode.CREDSSP, "Administrator", ""))
          .isEqualTo(AttemptResult.SUCCESS);
    }
  }

  @Test
  public void probeAndAuthenticate_spnegoMicAcceptCompletedAndServerTargetNameStrip_succeeds()
      throws Exception {
    CredSspServerOptions opts = createSpnegoEpaOptions(LOOPBACK_HOST);

    ProbeOutcome probe;
    try (ServerSocket server = startFakeCredSspServer(opts)) {
      int port = server.getLocalPort();
      probe = client.probe(LOOPBACK_HOST, port, "canary", "invalid");
      assertThat(probe.isVerifiable()).isTrue();
      assertThat(probe.mode()).isEqualTo(AuthMode.CREDSSP_SPNEGO);
      assertThat(probe.resolvedAddress()).hasValue(LOOPBACK_ADDR);

      assertThat(
              client.authenticate(LOOPBACK_HOST, port, AuthMode.CREDSSP_SPNEGO, "admin", "wrong"))
          .isEqualTo(AttemptResult.AUTH_FAILED);
    }

    CredSspServerOptions pinnedHostOpts = createSpnegoEpaOptions("rdp.corp.internal");
    try (ServerSocket server = startFakeCredSspServer(pinnedHostOpts)) {
      assertThat(
              client.authenticate(
                  "rdp.corp.internal",
                  probe.resolvedAddress(),
                  server.getLocalPort(),
                  AuthMode.CREDSSP_SPNEGO,
                  "admin",
                  "password"))
          .isEqualTo(AttemptResult.SUCCESS);
    }

    // Also test SPNEGO mechListMIC triggered by non-preferred supportedMech (negState = 1).
    CredSspServerOptions altMechOpts = new CredSspServerOptions();
    altMechOpts.requireSpnego = true;
    altMechOpts.useAlternateSupportedMechOid = true;
    altMechOpts.validCredentials = ImmutableMap.of("admin", "password");
    try (ServerSocket server = startFakeCredSspServer(altMechOpts)) {
      int port = server.getLocalPort();
      assertThat(
              client.authenticate(
                  LOOPBACK_HOST, port, AuthMode.CREDSSP_SPNEGO, "admin", "password"))
          .isEqualTo(AttemptResult.SUCCESS);
    }
  }

  @Test
  public void probeAndAuthenticate_sha384AndSha512TlsChannelBindings_verifiedIndependently()
      throws Exception {
    GeneratedTlsIdentity sha384Identity =
        generateSelfSignedEcIdentity("secp384r1", "SHA384withECDSA", oidEcdsaSha384, true);
    CredSspServerOptions sha384Opts = new CredSspServerOptions();
    sha384Opts.identity = sha384Identity;
    sha384Opts.requireEpaChannelBindings = true;
    sha384Opts.expectedCbtDigestAlg = "SHA-384";
    sha384Opts.validCredentials = ImmutableMap.of("admin", "password");
    try (ServerSocket server = startFakeCredSspServer(sha384Opts)) {
      assertThat(
              client.authenticate(
                  LOOPBACK_HOST, server.getLocalPort(), AuthMode.CREDSSP, "admin", "password"))
          .isEqualTo(AttemptResult.SUCCESS);
    }

    GeneratedTlsIdentity sha512Identity =
        generateSelfSignedEcIdentity("secp521r1", "SHA512withECDSA", oidEcdsaSha512, true);
    CredSspServerOptions sha512Opts = new CredSspServerOptions();
    sha512Opts.identity = sha512Identity;
    sha512Opts.requireEpaChannelBindings = true;
    sha512Opts.expectedCbtDigestAlg = "SHA-512";
    sha512Opts.validCredentials = ImmutableMap.of("admin", "password");
    try (ServerSocket server = startFakeCredSspServer(sha512Opts)) {
      assertThat(
              client.authenticate(
                  LOOPBACK_HOST, server.getLocalPort(), AuthMode.CREDSSP, "admin", "password"))
          .isEqualTo(AttemptResult.SUCCESS);
    }
  }

  @Test
  public void probe_credSspCanaryAcceptedOrKerberosOnlyOrTimeout_failsClosed() throws Exception {
    // Direct CredSSP server accepting canary fails closed to UNSUPPORTED / AUTH_UNSUPPORTED.
    CredSspServerOptions acceptAllDirect = new CredSspServerOptions();
    acceptAllDirect.acceptAnyCredentials = true;
    try (ServerSocket srv = startFakeCredSspServer(acceptAllDirect)) {
      ProbeOutcome probe = client.probe(LOOPBACK_HOST, srv.getLocalPort(), "canary", "invalid");
      assertThat(probe.isVerifiable()).isFalse();
      assertThat(probe.mode()).isEqualTo(AuthMode.UNSUPPORTED);
      assertThat(probe.status()).isEqualTo(AttemptResult.AUTH_UNSUPPORTED);
      assertThat(probe.resolvedAddress()).isEmpty();
    }

    // SPNEGO fallback server accepting canary also fails closed to UNSUPPORTED / AUTH_UNSUPPORTED.
    CredSspServerOptions acceptAllSpnego = new CredSspServerOptions();
    acceptAllSpnego.requireSpnego = true;
    acceptAllSpnego.step2ErrorOnRawNtlm = true;
    acceptAllSpnego.acceptAnyCredentials = true;
    try (ServerSocket srv = startFakeCredSspServer(acceptAllSpnego)) {
      ProbeOutcome probe = client.probe(LOOPBACK_HOST, srv.getLocalPort(), "canary", "invalid");
      assertThat(probe.isVerifiable()).isFalse();
      assertThat(probe.mode()).isEqualTo(AuthMode.UNSUPPORTED);
      assertThat(probe.status()).isEqualTo(AttemptResult.AUTH_UNSUPPORTED);
    }

    // Kerberos-only server returning Step 2 errorCode on both raw NTLM and SPNEGO -> UNSUPPORTED.
    CredSspServerOptions kerberosOnly = new CredSspServerOptions();
    kerberosOnly.alwaysReturnStep2Error = true;
    try (ServerSocket srv = startFakeCredSspServer(kerberosOnly)) {
      ProbeOutcome probe = client.probe(LOOPBACK_HOST, srv.getLocalPort(), "canary", "invalid");
      assertThat(probe.isVerifiable()).isFalse();
      assertThat(probe.status()).isEqualTo(AttemptResult.AUTH_UNSUPPORTED);
    }

    // SPNEGO Step 2 negState == reject (2) -> AUTH_UNSUPPORTED.
    CredSspServerOptions spnegoReject = new CredSspServerOptions();
    spnegoReject.requireSpnego = true;
    spnegoReject.step2ErrorOnRawNtlm = true;
    spnegoReject.step2SpnegoReject = true;
    try (ServerSocket srv = startFakeCredSspServer(spnegoReject)) {
      ProbeOutcome probe = client.probe(LOOPBACK_HOST, srv.getLocalPort(), "canary", "invalid");
      assertThat(probe.isVerifiable()).isFalse();
      assertThat(probe.status()).isEqualTo(AttemptResult.AUTH_UNSUPPORTED);
    }

    // Server timing out at Step 4 returns NOT_RDP_SERVICE (never marked verifiable on probe).
    CredSspServerOptions step4Hang = new CredSspServerOptions();
    step4Hang.hangBeforeStep4Millis = 400;
    RdpCredentialClient fastTimeoutClient =
        new RdpCredentialClient(socketFactory, Duration.ofMillis(120), Duration.ofMillis(40));
    try (ServerSocket srv = startFakeCredSspServer(step4Hang)) {
      int port = srv.getLocalPort();
      ProbeOutcome probe = fastTimeoutClient.probe(LOOPBACK_HOST, port, "canary", "invalid");
      assertThat(probe.isVerifiable()).isFalse();
      assertThat(probe.status()).isEqualTo(AttemptResult.NOT_RDP_SERVICE);
      assertThat(fastTimeoutClient.authenticate(LOOPBACK_HOST, port, AuthMode.CREDSSP, "u", "p"))
          .isEqualTo(AttemptResult.NOT_RDP_SERVICE);
    }
  }

  @Test
  public void probeAndRunTlsExchange_setSoTimeoutTransitionsAndDeadlineInputStream_enforced()
      throws Exception {
    // 1. Deterministic unit test of DeadlineInputStream (monotonic deadline + capRemainingTimeout).
    AtomicLong fakeNanos = new AtomicLong(1_000_000_000L);
    try (ServerSocket srv = new ServerSocket(0, 4, LOOPBACK_ADDR)) {
      executor.execute(() -> {
        try (Socket accepted = srv.accept()) {
          accepted.getOutputStream().write(new byte[] {1, 2, 3, 4});
          accepted.getOutputStream().flush();
          Thread.sleep(Duration.ofMillis(500));
        } catch (InterruptedException e) {
          Thread.currentThread().interrupt();
        } catch (IOException ignored) {
          // Tear down.
        }
      });
      try (Socket sock = new Socket(LOOPBACK_ADDR, srv.getLocalPort())) {
        RdpNtlmCredSsp.DeadlineInputStream dis =
            new RdpNtlmCredSsp.DeadlineInputStream(sock, Duration.ofMillis(500), fakeNanos::get);
        assertThat(dis.read()).isEqualTo(1);
        assertThat(sock.getSoTimeout()).isEqualTo(500);

        fakeNanos.addAndGet(Duration.ofMillis(200).toNanos());
        byte[] twoBytes = new byte[2];
        assertThat(dis.read(twoBytes, 0, 2)).isEqualTo(2);
        assertThat(sock.getSoTimeout()).isEqualTo(300);

        // Capping to a larger value (900ms > 300ms remaining) preserves the 300ms session deadline.
        dis.capRemainingTimeout(Duration.ofMillis(900));
        assertThat(sock.getSoTimeout()).isEqualTo(300);

        // Capping to a smaller value (80ms < 300ms remaining) tightens the deadline to 80ms.
        dis.capRemainingTimeout(Duration.ofMillis(80));
        assertThat(sock.getSoTimeout()).isEqualTo(80);

        // Advancing clock to the deadline throws SocketTimeoutException immediately.
        fakeNanos.addAndGet(Duration.ofMillis(80).toNanos());
        SocketTimeoutException ste = assertThrows(SocketTimeoutException.class, dis::read);
        assertThat(ste).hasMessageThat().contains("deadline exceeded");
      }
    }

    // 2. Transition 1 (C24): probe restores full timeout (> 3s X.224 cap) before TLS handshake.
    RdpCredentialClient longAuthClient =
        new RdpCredentialClient(socketFactory, Duration.ofMillis(4800), Duration.ofMillis(60));
    try (ServerSocket slowTlsSrv =
        startRawServer(raw -> {
          readClientX224ConnReq(raw.getInputStream());
          sendX224Confirm(raw.getOutputStream(), 0x02, 0x02); // PROTOCOL_HYBRID
          // Sleep past X224_PROBE_TIMEOUT (3000ms) before starting TLS handshake.
          Thread.sleep(Duration.ofMillis(3200));
          try (SSLSocket ssl =
              (SSLSocket)
                  defaultIdentity
                      .sslContext
                      .getSocketFactory()
                      .createSocket(raw, LOOPBACK_HOST, raw.getPort(), true)) {
            ssl.setUseClientMode(false);
            ssl.startHandshake();
            testReadDer(ssl.getInputStream());
            byte[] srvChal = buildTestNtlmChallenge(false, false, false, null);
            byte[] negoItem = testDerTlv(0x30, testDerTlv(0xa0, testDerTlv(0x04, srvChal)));
            byte[] tsChal =
                testDerTlv(
                    0x30,
                    concat(
                        testDerTlv(0xa0, testDerInt(6)),
                        testDerTlv(0xa1, testDerTlv(0x30, negoItem))));
            ssl.getOutputStream().write(tsChal);
            ssl.getOutputStream().flush();
            testReadDer(ssl.getInputStream());
            // Close TLS to signal AUTH_FAILED on canary -> verifiable CREDSSP!
          }
        })) {
      ProbeOutcome probe =
          longAuthClient.probe(LOOPBACK_HOST, slowTlsSrv.getLocalPort(), "canary", "invalid");
      assertThat(probe.isVerifiable()).isTrue();
      assertThat(probe.mode()).isEqualTo(AuthMode.CREDSSP);
    }

    // 3. Transition 2 (C24 + C2): both slow-path PDU_TYPE2_UPDATE and FastPath cap drain timeout
    // before delayed server close, whereas immediate post-frame EOF returns REJECTED.
    RdpCredentialClient drainClient =
        new RdpCredentialClient(socketFactory, Duration.ofSeconds(4), Duration.ofMillis(80));
    try (ServerSocket slowPathActive =
            startFakeNonNlaTlsServer(NonNlaMode.SLOWPATH_UPDATE_DELAYED_CLOSE, ImmutableMap.of());
        ServerSocket fastPathActive =
            startFakeNonNlaTlsServer(NonNlaMode.FASTPATH_UPDATE_DELAYED_CLOSE, ImmutableMap.of());
        ServerSocket fastPathDrop =
            startFakeNonNlaTlsServer(NonNlaMode.FASTPATH_IMMEDIATE_EOF, ImmutableMap.of());
        ServerSocket slowPathDrop =
            startFakeNonNlaTlsServer(NonNlaMode.SLOWPATH_IMMEDIATE_EOF, ImmutableMap.of())) {
      assertThat(
              drainClient.authenticate(
                  LOOPBACK_HOST,
                  slowPathActive.getLocalPort(),
                  AuthMode.TLS_INLINE,
                  "admin",
                  "password"))
          .isEqualTo(AttemptResult.SUCCESS);
      assertThat(
              drainClient.authenticate(
                  LOOPBACK_HOST,
                  fastPathActive.getLocalPort(),
                  AuthMode.TLS_INLINE,
                  "admin",
                  "password"))
          .isEqualTo(AttemptResult.SUCCESS);
      assertThat(
              drainClient.authenticate(
                  LOOPBACK_HOST,
                  fastPathDrop.getLocalPort(),
                  AuthMode.TLS_INLINE,
                  "admin",
                  "password"))
          .isEqualTo(AttemptResult.AUTH_FAILED);
      assertThat(
              drainClient.authenticate(
                  LOOPBACK_HOST,
                  slowPathDrop.getLocalPort(),
                  AuthMode.TLS_INLINE,
                  "admin",
                  "password"))
          .isEqualTo(AttemptResult.AUTH_FAILED);
    }
  }

  @Test
  public void probe_tcpAndTlsEchoServers_neverReportRdpOrValidCredentials() throws Exception {
    try (ServerSocket tcpEcho =
        startRawServer(sock -> {
          byte[] buf = new byte[512];
          int n = sock.getInputStream().read(buf);
          if (n > 0) {
            sock.getOutputStream().write(buf, 0, n);
            sock.getOutputStream().flush();
          }
        })) {
      ProbeOutcome p = client.probe(LOOPBACK_HOST, tcpEcho.getLocalPort(), "admin", "password");
      assertThat(p.isVerifiable()).isFalse();
      assertThat(p.status()).isEqualTo(AttemptResult.NOT_RDP_SERVICE);
    }

    try (ServerSocket tlsEcho =
        startRawServer(raw -> {
          readTpkt(raw.getInputStream());
          sendX224Confirm(raw.getOutputStream(), 0x02, 0x02); // PROTOCOL_HYBRID
          try (SSLSocket ssl =
              (SSLSocket)
                  defaultIdentity
                      .sslContext
                      .getSocketFactory()
                      .createSocket(raw, LOOPBACK_HOST, raw.getPort(), true)) {
            ssl.setUseClientMode(false);
            ssl.startHandshake();
            byte[] msg = testReadDer(ssl.getInputStream());
            ssl.getOutputStream().write(msg);
            ssl.getOutputStream().flush();
          }
        })) {
      int port = tlsEcho.getLocalPort();
      ProbeOutcome p = client.probe(LOOPBACK_HOST, port, "admin", "password");
      assertThat(p.isVerifiable()).isFalse();
      assertThat(client.authenticate(LOOPBACK_HOST, port, AuthMode.CREDSSP, "admin", "password"))
          .isEqualTo(AttemptResult.AUTH_UNSUPPORTED);
    }
  }

  @Test
  public void probeAndAuthenticate_nonNlaTlsChannel1005AndEdgePdus_handledAccurately()
      throws Exception {
    // Non-default channel 1005 is joined and verified in startFakeNonNlaTlsServer; also verify
    // fallback to 1003 when SC_NET is omitted.
    AtomicBoolean joined1005 = new AtomicBoolean();
    try (ServerSocket fastPathThenSaveSession =
        startFakeNonNlaTlsServer(
            NonNlaMode.FASTPATH_THEN_SAVE_SESSION_INFO, ImmutableMap.of(), true, joined1005)) {
      int port = fastPathThenSaveSession.getLocalPort();
      ProbeOutcome probe = client.probe(LOOPBACK_HOST, port, "canary", "invalid");
      assertThat(probe.mode()).isEqualTo(AuthMode.NO_AUTH);
      assertThat(joined1005.get()).isTrue();
      assertThat(client.authenticate(LOOPBACK_HOST, port, AuthMode.NO_AUTH, "", ""))
          .isEqualTo(AttemptResult.SUCCESS);
    }

    try (ServerSocket fallback1003 =
        startFakeNonNlaTlsServer(
            NonNlaMode.NO_AUTH_SAVE_SESSION_INFO, ImmutableMap.of(), false, null)) {
      assertThat(
              client.authenticate(
                  LOOPBACK_HOST, fallback1003.getLocalPort(), AuthMode.NO_AUTH, "", ""))
          .isEqualTo(AttemptResult.SUCCESS);
    }

    try (ServerSocket fastPathThenLogonErr =
        startFakeNonNlaTlsServer(
            NonNlaMode.FASTPATH_THEN_LOGON_ERROR_ON_BAD_CREDS,
            ImmutableMap.of("admin", "password"))) {
      int port = fastPathThenLogonErr.getLocalPort();
      ProbeOutcome probe = client.probe(LOOPBACK_HOST, port, "canary", "invalid");
      assertThat(probe.mode()).isEqualTo(AuthMode.TLS_INLINE);
      assertThat(client.authenticate(LOOPBACK_HOST, port, AuthMode.TLS_INLINE, "admin", "wrong"))
          .isEqualTo(AttemptResult.AUTH_FAILED);
      assertThat(client.authenticate(LOOPBACK_HOST, port, AuthMode.TLS_INLINE, "admin", "password"))
          .isEqualTo(AttemptResult.SUCCESS);
    }

    // INFOTYPE_LOGON_EXTENDED_INF (C1): 0x02 error bit (or 0x03) rejects; 0x01 cookie bit accepts;
    // 0x00 or non-logon infoType is ignored.
    try (ServerSocket logonExErr =
            startFakeNonNlaTlsServer(NonNlaMode.LOGON_EXTENDED_ERROR_BIT, ImmutableMap.of());
        ServerSocket logonExBoth =
            startFakeNonNlaTlsServer(
                NonNlaMode.LOGON_EXTENDED_COOKIE_AND_ERROR_BITS, ImmutableMap.of());
        ServerSocket logonExCookie =
            startFakeNonNlaTlsServer(NonNlaMode.LOGON_EXTENDED_COOKIE_ONLY, ImmutableMap.of());
        ServerSocket nonLogonSave =
            startFakeNonNlaTlsServer(
                NonNlaMode.NON_LOGON_SAVE_SESSION_THEN_TIMEOUT, ImmutableMap.of());
        ServerSocket zeroErrThenSave =
            startFakeNonNlaTlsServer(
                NonNlaMode.ZERO_ERROR_INFO_THEN_SAVE_SESSION, ImmutableMap.of());
        ServerSocket disconnectPre =
            startFakeNonNlaTlsServer(
                NonNlaMode.DISCONNECT_ULTIMATUM_PRE_DEMAND, ImmutableMap.of());
        ServerSocket disconnectPost =
            startFakeNonNlaTlsServer(
                NonNlaMode.DISCONNECT_ULTIMATUM_POST_ACTIVATION, ImmutableMap.of());
        ServerSocket deactivateAll =
            startFakeNonNlaTlsServer(NonNlaMode.DEACTIVATE_ALL_POST_ACTIVATION, ImmutableMap.of());
        ServerSocket malformedFp2 =
            startFakeNonNlaTlsServer(NonNlaMode.MALFORMED_FASTPATH_2B, ImmutableMap.of());
        ServerSocket malformedFp3 =
            startFakeNonNlaTlsServer(NonNlaMode.MALFORMED_FASTPATH_3B, ImmutableMap.of())) {
      assertThat(
              client.authenticate(
                  LOOPBACK_HOST, logonExErr.getLocalPort(), AuthMode.TLS_INLINE, "admin", "pw"))
          .isEqualTo(AttemptResult.AUTH_FAILED);
      assertThat(
              client.authenticate(
                  LOOPBACK_HOST, logonExBoth.getLocalPort(), AuthMode.TLS_INLINE, "admin", "pw"))
          .isEqualTo(AttemptResult.AUTH_FAILED);
      assertThat(
              client.authenticate(
                  LOOPBACK_HOST, logonExCookie.getLocalPort(), AuthMode.NO_AUTH, "", ""))
          .isEqualTo(AttemptResult.SUCCESS);
      assertThat(
              client.authenticate(
                  LOOPBACK_HOST, nonLogonSave.getLocalPort(), AuthMode.NO_AUTH, "", ""))
          .isEqualTo(AttemptResult.AUTH_UNSUPPORTED);
      assertThat(
              client.authenticate(
                  LOOPBACK_HOST, zeroErrThenSave.getLocalPort(), AuthMode.NO_AUTH, "", ""))
          .isEqualTo(AttemptResult.SUCCESS);
      assertThat(
              client.authenticate(
                  LOOPBACK_HOST, disconnectPre.getLocalPort(), AuthMode.TLS_INLINE, "admin", "pw"))
          .isEqualTo(AttemptResult.AUTH_FAILED);
      assertThat(
              client.authenticate(
                  LOOPBACK_HOST, disconnectPost.getLocalPort(), AuthMode.NO_AUTH, "", ""))
          .isEqualTo(AttemptResult.AUTH_FAILED);
      assertThat(
              client.authenticate(
                  LOOPBACK_HOST, deactivateAll.getLocalPort(), AuthMode.TLS_INLINE, "admin", "pw"))
          .isEqualTo(AttemptResult.AUTH_FAILED);
      assertThat(
              client.authenticate(
                  LOOPBACK_HOST, malformedFp2.getLocalPort(), AuthMode.TLS_INLINE, "admin", "pw"))
          .isEqualTo(AttemptResult.AUTH_UNSUPPORTED);
      assertThat(
              client.authenticate(
                  LOOPBACK_HOST, malformedFp3.getLocalPort(), AuthMode.NO_AUTH, "", ""))
          .isEqualTo(AttemptResult.AUTH_UNSUPPORTED);
    }
  }

  @Test
  public void authenticate_protocolMismatchAndNoAuthRejection_returnsExpectedResults()
      throws Exception {
    CredSspServerOptions hybridSrvOpts = new CredSspServerOptions();
    hybridSrvOpts.validCredentials = ImmutableMap.of("admin", "password");
    try (ServerSocket hybridSrv = startFakeCredSspServer(hybridSrvOpts);
        ServerSocket sslGreeter =
            startFakeNonNlaTlsServer(NonNlaMode.LOGIN_SCREEN_GREETER, ImmutableMap.of())) {
      // TLS_INLINE and NO_AUTH against a PROTOCOL_HYBRID server -> AUTH_UNSUPPORTED.
      assertThat(
              client.authenticate(
                  LOOPBACK_HOST,
                  hybridSrv.getLocalPort(),
                  AuthMode.TLS_INLINE,
                  "admin",
                  "password"))
          .isEqualTo(AttemptResult.AUTH_UNSUPPORTED);
      assertThat(
              client.authenticate(
                  LOOPBACK_HOST, hybridSrv.getLocalPort(), AuthMode.NO_AUTH, "", ""))
          .isEqualTo(AttemptResult.AUTH_UNSUPPORTED);

      // CREDSSP against a PROTOCOL_SSL server -> AUTH_UNSUPPORTED.
      assertThat(
              client.authenticate(
                  LOOPBACK_HOST, sslGreeter.getLocalPort(), AuthMode.CREDSSP, "admin", "password"))
          .isEqualTo(AttemptResult.AUTH_UNSUPPORTED);

      // NO_AUTH against a server showing DESKTOP_ACTIVE without SAVE_SESSION_INFO -> AUTH_FAILED.
      assertThat(
              client.authenticate(
                  LOOPBACK_HOST, sslGreeter.getLocalPort(), AuthMode.NO_AUTH, "", ""))
          .isEqualTo(AttemptResult.AUTH_FAILED);
    }
  }

  @Test
  public void probeAndAuthenticate_credSspV3LegacyAndDomainUser_sendsConstantV6AndVerifiesDomain()
      throws Exception {
    CredSspServerOptions opts = new CredSspServerOptions();
    opts.version = 2;
    opts.omitServerVersion = true;
    opts.omitChallengeTimestamp = true;
    opts.includeChallengeAvFlags = true;
    opts.protocol = 0x08; // PROTOCOL_HYBRID_EX
    opts.noKeyExch = true;
    opts.expectedDomain = "CORP";
    opts.validCredentials = ImmutableMap.of("Administrator", "Password1");

    try (ServerSocket server = startFakeCredSspServer(opts)) {
      int port = server.getLocalPort();
      ProbeOutcome probe = client.probe(LOOPBACK_HOST, port, "canary", "invalid");
      assertThat(probe.mode()).isEqualTo(AuthMode.CREDSSP);

      assertThat(
              client.authenticate(
                  LOOPBACK_HOST, port, AuthMode.CREDSSP, "CORP\\Administrator", "Password1"))
          .isEqualTo(AttemptResult.SUCCESS);
      assertThat(
              client.authenticate(
                  LOOPBACK_HOST, port, AuthMode.CREDSSP, "OTHER\\Administrator", "Password1"))
          .isEqualTo(AttemptResult.AUTH_FAILED);
    }
  }

  @Test
  public void authenticate_credSspTamperedPubKeyOrMac_rejectsWithAuthFailed() throws Exception {
    CredSspServerOptions tamperedKey = new CredSspServerOptions();
    tamperedKey.tamperPubKey = true;
    tamperedKey.validCredentials = ImmutableMap.of("admin", "password");
    try (ServerSocket server = startFakeCredSspServer(tamperedKey)) {
      assertThat(
              client.authenticate(
                  LOOPBACK_HOST, server.getLocalPort(), AuthMode.CREDSSP, "admin", "password"))
          .isEqualTo(AttemptResult.AUTH_FAILED);
    }

    CredSspServerOptions tamperedMac = new CredSspServerOptions();
    tamperedMac.tamperMac = true;
    tamperedMac.validCredentials = ImmutableMap.of("admin", "password");
    try (ServerSocket server = startFakeCredSspServer(tamperedMac)) {
      assertThat(
              client.authenticate(
                  LOOPBACK_HOST, server.getLocalPort(), AuthMode.CREDSSP, "admin", "password"))
          .isEqualTo(AttemptResult.AUTH_FAILED);
    }
  }

  @Test
  public void authenticate_credSspLockedOrDisabledAccount_returnsAccountUnavailable()
      throws Exception {
    CredSspServerOptions opts = new CredSspServerOptions();
    opts.errorCodes =
        ImmutableMap.of(
            "locked", 0xc0000234,
            "disabled", 0xc0000072,
            "wrong", 0xc000006d);

    try (ServerSocket server = startFakeCredSspServer(opts)) {
      int port = server.getLocalPort();
      assertThat(client.authenticate(LOOPBACK_HOST, port, AuthMode.CREDSSP, "locked", "password"))
          .isEqualTo(AttemptResult.ACCOUNT_UNAVAILABLE);
      assertThat(client.authenticate(LOOPBACK_HOST, port, AuthMode.CREDSSP, "disabled", ""))
          .isEqualTo(AttemptResult.ACCOUNT_UNAVAILABLE);
      assertThat(client.authenticate(LOOPBACK_HOST, port, AuthMode.CREDSSP, "wrong", "password"))
          .isEqualTo(AttemptResult.AUTH_FAILED);
    }
  }

  @Test
  public void probeAndAuthenticate_nonNlaTlsModes_distinguishesInlineNoAuthAndGreeters()
      throws Exception {
    try (ServerSocket inlineSrv =
        startFakeNonNlaTlsServer(NonNlaMode.INLINE_AUTH, ImmutableMap.of("admin", "password"))) {
      int port = inlineSrv.getLocalPort();
      ProbeOutcome probe = client.probe(LOOPBACK_HOST, port, "canary", "invalid");
      assertThat(probe.mode()).isEqualTo(AuthMode.TLS_INLINE);
      assertThat(client.authenticate(LOOPBACK_HOST, port, AuthMode.TLS_INLINE, "admin", "wrong"))
          .isEqualTo(AttemptResult.AUTH_FAILED);
      assertThat(client.authenticate(LOOPBACK_HOST, port, AuthMode.TLS_INLINE, "admin", "password"))
          .isEqualTo(AttemptResult.SUCCESS);
    }

    try (ServerSocket noAuthSrv =
        startFakeNonNlaTlsServer(NonNlaMode.NO_AUTH_SAVE_SESSION_INFO, ImmutableMap.of())) {
      int port = noAuthSrv.getLocalPort();
      ProbeOutcome probe = client.probe(LOOPBACK_HOST, port, "canary", "invalid");
      assertThat(probe.mode()).isEqualTo(AuthMode.NO_AUTH);
      assertThat(client.authenticate(LOOPBACK_HOST, port, AuthMode.NO_AUTH, "", ""))
          .isEqualTo(AttemptResult.SUCCESS);
    }

    try (ServerSocket xrdpSrv =
        startFakeNonNlaTlsServer(NonNlaMode.XRDP_LICENSE_REQUEST, ImmutableMap.of())) {
      ProbeOutcome probe = client.probe(LOOPBACK_HOST, xrdpSrv.getLocalPort(), "canary", "invalid");
      assertThat(probe.isVerifiable()).isFalse();
      assertThat(probe.status()).isEqualTo(AttemptResult.AUTH_UNSUPPORTED);
    }

    try (ServerSocket greeterSrv =
        startFakeNonNlaTlsServer(NonNlaMode.LOGIN_SCREEN_GREETER, ImmutableMap.of())) {
      ProbeOutcome probe =
          client.probe(LOOPBACK_HOST, greeterSrv.getLocalPort(), "canary", "invalid");
      assertThat(probe.isVerifiable()).isFalse();
      assertThat(probe.status()).isEqualTo(AttemptResult.AUTH_UNSUPPORTED);
    }
  }

  @Test
  public void probeAndMaliciousInputs_handlesDerErrorsAnd16BitSecurityBufferBounds()
      throws Exception {
    int closedPort;
    try (ServerSocket closed = new ServerSocket(0, 1, LOOPBACK_ADDR)) {
      closedPort = closed.getLocalPort();
    }
    assertThat(client.probe(LOOPBACK_HOST, closedPort, "u", "p").status())
        .isEqualTo(AttemptResult.NOT_RDP_SERVICE);

    try (ServerSocket httpSrv =
        startRawServer(sock ->
            sock.getOutputStream().write("HTTP/1.1 400 Bad Request\r\n\r\n".getBytes(US_ASCII)))) {
      assertThat(client.probe(LOOPBACK_HOST, httpSrv.getLocalPort(), "u", "p").status())
          .isEqualTo(AttemptResult.NOT_RDP_SERVICE);
    }

    try (ServerSocket negFailSrv =
        startRawServer(sock -> {
          readClientX224ConnReq(sock.getInputStream());
          sendX224Confirm(sock.getOutputStream(), 0x03, 0x02); // RDP_NEG_FAILURE
        })) {
      ProbeOutcome p = client.probe(LOOPBACK_HOST, negFailSrv.getLocalPort(), "u", "p");
      assertThat(p.isVerifiable()).isFalse();
      assertThat(p.status()).isEqualTo(AttemptResult.AUTH_UNSUPPORTED);
    }

    try (ServerSocket legacyRdpSrv =
        startRawServer(sock -> {
          readClientX224ConnReq(sock.getInputStream());
          sock.getOutputStream()
              .write(new byte[] {0x03, 0x00, 0x00, 0x0b, 0x06, (byte) 0xd0, 0, 0, 0, 0, 0});
          sock.getOutputStream().flush();
        })) {
      ProbeOutcome p = client.probe(LOOPBACK_HOST, legacyRdpSrv.getLocalPort(), "u", "p");
      assertThat(p.isVerifiable()).isFalse();
      assertThat(p.status()).isEqualTo(AttemptResult.AUTH_UNSUPPORTED);
    }

    SSLSocket emptyCertSocket = mock(SSLSocket.class);
    SSLSession emptyCertSession = mock(SSLSession.class);
    when(emptyCertSocket.getSession()).thenReturn(emptyCertSession);
    when(emptyCertSession.getPeerCertificates()).thenReturn(new Certificate[0]);
    assertThat(
            RdpNtlmCredSsp.authenticateCredSsp(
                emptyCertSocket, LOOPBACK_HOST, "u", "p", "", /* spnegoInit= */ false))
        .isEqualTo(RdpNtlmCredSsp.AuthStatus.NOT_RDP_SERVICE);

    assertThat(RdpNtlmCredSsp.derEncodeLength(0x010203))
        .isEqualTo(new byte[] {(byte) 0x83, 0x01, 0x02, 0x03});
    assertThat(RdpNtlmCredSsp.derEncodeLength(0x01020304))
        .isEqualTo(new byte[] {(byte) 0x84, 0x01, 0x02, 0x03, 0x04});

    assertThat(client.authenticate(LOOPBACK_HOST, closedPort, AuthMode.UNSUPPORTED, "u", "p"))
        .isEqualTo(AttemptResult.AUTH_UNSUPPORTED);

    // Oversized DER frame (1 MiB > 64 KiB cap) throws IOException (not EOFException) with size msg.
    ByteArrayInputStream oversized =
        new ByteArrayInputStream(new byte[] {0x30, (byte) 0x83, 0x10, 0x00, 0x00});
    IOException thrown =
        assertThrows(IOException.class, () -> RdpNtlmCredSsp.readDerMessage(oversized));
    assertThat(thrown).isNotInstanceOf(EOFException.class);
    assertThat(thrown).hasMessageThat().contains("maximum allowed size");

    // Non-SEQUENCE tag (0x31) is rejected immediately before reading the body.
    ByteArrayInputStream nonSequence = new ByteArrayInputStream(new byte[] {0x31, 0x10});
    IOException tagErr =
        assertThrows(IOException.class, () -> RdpNtlmCredSsp.readDerMessage(nonSequence));
    assertThat(tagErr).isNotInstanceOf(EOFException.class);
    assertThat(tagErr).hasMessageThat().contains("Expected DER SEQUENCE tag 0x30");

    assertThrows(
        EOFException.class,
        () -> RdpNtlmCredSsp.readDerMessage(new ByteArrayInputStream(new byte[0])));

    // Overflow-safe TargetInfo offset (0x7ffffffa + 10) returns empty rather than throwing.
    ByteBuffer overflowChal = ByteBuffer.allocate(56).order(ByteOrder.LITTLE_ENDIAN);
    overflowChal.put("NTLMSSP\0".getBytes(US_ASCII)).putInt(2);
    overflowChal.position(40);
    overflowChal.putShort((short) 10).putShort((short) 10).putInt(0x7ffffffa);
    assertThat(
            RdpNtlmCredSsp.buildNtlmAuthenticate(
                new byte[40], overflowChal.array(), "u", "p", "", "h", new byte[0]))
        .isEmpty();

    // C14: Security buffer and AV pair 65,535-byte bounds checks.
    byte[] validChal = buildTestNtlmChallenge(false, false, false, null);
    assertThat(
            RdpNtlmCredSsp.buildNtlmAuthenticate(
                new byte[40], validChal, "u".repeat(32768), "p", "", "h", new byte[16]))
        .isEmpty();
    assertThat(
            RdpNtlmCredSsp.buildNtlmAuthenticate(
                new byte[40], validChal, "u", "p", "d".repeat(32768), "h", new byte[16]))
        .isEmpty();
    assertThat(
            RdpNtlmCredSsp.buildNtlmAuthenticate(
                new byte[40], validChal, "u", "p", "", "h".repeat(32760), new byte[16]))
        .isEmpty();

    // Large server TargetInfo (~65,480 bytes) pushing ntResp past 65,535 bytes -> empty.
    ByteBuffer hugeTi = ByteBuffer.allocate(65484).order(ByteOrder.LITTLE_ENDIAN);
    hugeTi.putShort((short) 0x0001).putShort((short) 65476);
    hugeTi.position(4 + 65476);
    hugeTi.putShort((short) 0).putShort((short) 0);
    ByteBuffer hugeChal = ByteBuffer.allocate(56 + 65484).order(ByteOrder.LITTLE_ENDIAN);
    hugeChal.put("NTLMSSP\0".getBytes(US_ASCII)).putInt(2);
    hugeChal.position(20);
    hugeChal.putInt(0x60088235).put(new byte[] {1, 2, 3, 4, 5, 6, 7, 8});
    hugeChal.position(40);
    hugeChal.putShort((short) 65484).putShort((short) 65484).putInt(56);
    hugeChal.position(56);
    hugeChal.put(hugeTi.array());
    assertThat(
            RdpNtlmCredSsp.buildNtlmAuthenticate(
                new byte[40], hugeChal.array(), "u", "p", "", "h", new byte[16]))
        .isEmpty();

    assertThrows(
        IllegalArgumentException.class,
        () ->
            RdpNtlmCredSsp.extractSubjectPublicKey(
                new byte[] {0x30, (byte) 0x84, 0x7f, (byte) 0xff, (byte) 0xff, (byte) 0xff}));
  }

  // --- Self-contained fake RDP test servers (zero production crypto/DER helper calls) ---

  // Configure all fields before passing to startFakeCredSspServer; worker threads read without
  // synchronization.
  private static final class CredSspServerOptions {
    GeneratedTlsIdentity identity = defaultIdentity;
    int version = 6;
    int protocol = 0x02;
    ImmutableMap<String, String> validCredentials = ImmutableMap.of();
    ImmutableMap<String, Integer> errorCodes = ImmutableMap.of();
    String expectedDomain;
    String expectedTargetHost = LOOPBACK_HOST;
    String expectedCbtDigestAlg = "SHA-256";
    String injectServerTargetName;
    boolean acceptAnyCredentials;
    boolean alwaysReturnStep2Error;
    boolean step2ErrorOnRawNtlm;
    boolean step2SpnegoReject;
    boolean requestSpnegoMic;
    boolean useAlternateSupportedMechOid;
    boolean sendAcceptCompletedRoundTrip;
    int hangBeforeStep4Millis;
    boolean tamperPubKey;
    boolean tamperMac;
    boolean noKeyExch;
    boolean requireSpnego;
    boolean requireEpaChannelBindings;
    boolean omitServerVersion;
    boolean omitChallengeTimestamp;
    boolean includeChallengeAvFlags;
  }

  private static CredSspServerOptions createSpnegoEpaOptions(String expectedTargetHost) {
    CredSspServerOptions opts = new CredSspServerOptions();
    opts.version = 6;
    opts.requireSpnego = true;
    opts.step2ErrorOnRawNtlm = true;
    opts.requestSpnegoMic = true;
    opts.sendAcceptCompletedRoundTrip = true;
    opts.requireEpaChannelBindings = true;
    opts.injectServerTargetName = "CIFS/mitm-attacker.example";
    opts.expectedTargetHost = expectedTargetHost;
    opts.validCredentials = ImmutableMap.of("admin", "password");
    return opts;
  }

  private enum NonNlaMode {
    INLINE_AUTH,
    NO_AUTH_SAVE_SESSION_INFO,
    XRDP_LICENSE_REQUEST,
    LOGIN_SCREEN_GREETER,
    FASTPATH_THEN_SAVE_SESSION_INFO,
    FASTPATH_THEN_LOGON_ERROR_ON_BAD_CREDS,
    SLOWPATH_UPDATE_DELAYED_CLOSE,
    FASTPATH_UPDATE_DELAYED_CLOSE,
    FASTPATH_IMMEDIATE_EOF,
    SLOWPATH_IMMEDIATE_EOF,
    LOGON_EXTENDED_ERROR_BIT,
    LOGON_EXTENDED_COOKIE_AND_ERROR_BITS,
    LOGON_EXTENDED_COOKIE_ONLY,
    NON_LOGON_SAVE_SESSION_THEN_TIMEOUT,
    ZERO_ERROR_INFO_THEN_SAVE_SESSION,
    DISCONNECT_ULTIMATUM_PRE_DEMAND,
    DISCONNECT_ULTIMATUM_POST_ACTIVATION,
    DEACTIVATE_ALL_POST_ACTIVATION,
    MALFORMED_FASTPATH_2B,
    MALFORMED_FASTPATH_3B
  }

  private interface SocketHandler {
    void handle(Socket socket) throws Exception;
  }

  private ServerSocket startRawServer(SocketHandler handler) throws IOException {
    ServerSocket serverSocket = new ServerSocket(0, 16, LOOPBACK_ADDR);
    executor.execute(() -> {
      while (!serverSocket.isClosed()) {
        try {
          Socket clientSock = serverSocket.accept();
          executor.execute(() -> {
            try (clientSock) {
              clientSock.setSoTimeout(3000);
              handler.handle(clientSock);
            } catch (InterruptedException e) {
              Thread.currentThread().interrupt();
            } catch (Exception ignored) {
              // Expected when client closes after completing probe.
            }
          });
        } catch (IOException e) {
          break;
        }
      }
    });
    return serverSocket;
  }

  private static byte[] buildTestNtlmChallenge(
      boolean includeChallengeAvFlags,
      boolean omitChallengeTimestamp,
      boolean noKeyExch,
      String injectServerTargetName)
      throws IOException {
    byte[] srvChal = new byte[] {1, 2, 3, 4, 5, 6, 7, 8};
    ByteArrayOutputStream tiStream = new ByteArrayOutputStream();
    if (includeChallengeAvFlags) {
      ByteBuffer avFlags = ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN);
      avFlags.putShort((short) 6).putShort((short) 4).putInt(1);
      tiStream.write(avFlags.array());
    }
    if (!omitChallengeTimestamp) {
      ByteBuffer avTs = ByteBuffer.allocate(12).order(ByteOrder.LITTLE_ENDIAN);
      avTs.putShort((short) 7).putShort((short) 8).putLong(133500000000000000L);
      tiStream.write(avTs.array());
    }
    if (injectServerTargetName != null) {
      byte[] tnBytes = injectServerTargetName.getBytes(UTF_16LE);
      ByteBuffer avTn = ByteBuffer.allocate(4 + tnBytes.length).order(ByteOrder.LITTLE_ENDIAN);
      avTn.putShort((short) 9).putShort((short) tnBytes.length).put(tnBytes);
      tiStream.write(avTn.array());
    }
    tiStream.write(new byte[4]);
    byte[] tiBytes = tiStream.toByteArray();
    int flags = 0x20088235 | (noKeyExch ? 0 : 0x40000000);
    ByteBuffer chal = ByteBuffer.allocate(56 + tiBytes.length).order(ByteOrder.LITTLE_ENDIAN);
    chal.put("NTLMSSP\0".getBytes(US_ASCII)).putInt(2);
    chal.position(20);
    chal.putInt(flags);
    chal.put(srvChal);
    chal.position(40);
    chal.putShort((short) tiBytes.length).putShort((short) tiBytes.length).putInt(56);
    chal.position(56);
    chal.put(tiBytes);
    return chal.array();
  }

  private ServerSocket startFakeCredSspServer(CredSspServerOptions opts) throws IOException {
    return startRawServer(raw -> {
      readClientX224ConnReq(raw.getInputStream());
      sendX224Confirm(raw.getOutputStream(), 0x02, opts.protocol);
      try (SSLSocket ssl =
          (SSLSocket)
              opts.identity
                  .sslContext
                  .getSocketFactory()
                  .createSocket(raw, LOOPBACK_HOST, raw.getPort(), true)) {
        ssl.setUseClientMode(false);
        ssl.startHandshake();

        InputStream in = ssl.getInputStream();
        OutputStream out = ssl.getOutputStream();
        byte[] rawStep1 = testReadDer(in);
        if (rawStep1.length == 0) {
          return;
        }
        ParsedClientAuth step1 = parseClientTsAuth(rawStep1);
        boolean step1IsSpnego =
            step1.authMsg != null && step1.authMsg.length > 0 && (step1.authMsg[0] & 0xff) == 0x60;

        if (opts.alwaysReturnStep2Error || (opts.step2ErrorOnRawNtlm && !step1IsSpnego)) {
          byte[] codeBytes = ByteBuffer.allocate(5).put((byte) 0).putInt(0xc000000d).array();
          out.write(
              testDerTlv(
                  0x30,
                  concat(
                      testDerTlv(0xa0, testDerInt(opts.version)),
                      testDerTlv(0xa4, testDerTlv(0x02, codeBytes)))));
          out.flush();
          return;
        }
        if (opts.requireSpnego && !step1IsSpnego) {
          return;
        }
        if (opts.step2SpnegoReject) {
          byte[] rejectResp =
              testDerTlv(
                  0xa1, testDerTlv(0x30, testDerTlv(0xa0, testDerTlv(0x0a, new byte[] {0x02}))));
          byte[] negoItem = testDerTlv(0x30, testDerTlv(0xa0, testDerTlv(0x04, rejectResp)));
          out.write(
              testDerTlv(
                  0x30,
                  concat(
                      testDerTlv(0xa0, testDerInt(opts.version)),
                      testDerTlv(0xa1, testDerTlv(0x30, negoItem)))));
          out.flush();
          return;
        }

        byte[] step1RawNtlm =
            step1IsSpnego ? extractSpnegoInitNtlmToken(step1.authMsg) : step1.authMsg;
        byte[] chalBytes =
            buildTestNtlmChallenge(
                opts.includeChallengeAvFlags,
                opts.omitChallengeTimestamp,
                opts.noKeyExch,
                opts.injectServerTargetName);
        byte[] srvChal = Arrays.copyOfRange(chalBytes, 24, 32);

        byte[] chalToken;
        if (opts.requireSpnego) {
          int negState = opts.requestSpnegoMic ? 0x03 : 0x01;
          byte[] mechOid =
              opts.useAlternateSupportedMechOid
                  ? new byte[] {
                    0x06,
                    0x09,
                    0x2a,
                    (byte) 0x86,
                    0x48,
                    (byte) 0x82,
                    (byte) 0xf7,
                    0x12,
                    0x01,
                    0x02,
                    0x02
                  }
                  : ntlmsspOidTlv;
          chalToken =
              testDerTlv(
                  0xa1,
                  testDerTlv(
                      0x30,
                      concat(
                          testDerTlv(0xa0, testDerTlv(0x0a, new byte[] {(byte) negState})),
                          testDerTlv(0xa1, mechOid),
                          testDerTlv(0xa2, testDerTlv(0x04, chalBytes)))));
        } else {
          chalToken = chalBytes;
        }

        byte[] negoItem = testDerTlv(0x30, testDerTlv(0xa0, testDerTlv(0x04, chalToken)));
        byte[] negoField = testDerTlv(0xa1, testDerTlv(0x30, negoItem));
        byte[] tsChal =
            opts.omitServerVersion
                ? testDerTlv(0x30, negoField)
                : testDerTlv(0x30, concat(testDerTlv(0xa0, testDerInt(opts.version)), negoField));
        out.write(tsChal);
        out.flush();

        byte[] rawAuth = testReadDer(in);
        ParsedClientAuth parsed = parseClientTsAuth(rawAuth);
        // C6: Client must always advertise constant CREDSSP_CLIENT_VERSION (6) on Step 3.
        if (parsed.version != 6 || parsed.authMsg == null) {
          return;
        }

        byte[] ntlmAuthBytes = parsed.authMsg;
        byte[] spnegoMicBytes = null;
        if (opts.requireSpnego) {
          if (ntlmAuthBytes.length == 0 || (ntlmAuthBytes[0] & 0xff) != 0xa1) {
            return;
          }
          int[] p0 = {0};
          byte[] seq = readTlvVal(ntlmAuthBytes, p0);
          int[] p1 = {0};
          byte[] innerSeq = readTlvVal(seq, p1);
          int[] spIdx = {0};
          ntlmAuthBytes = null;
          while (spIdx[0] < innerSeq.length) {
            int tag = innerSeq[spIdx[0]] & 0xff;
            byte[] val = readTlvVal(innerSeq, spIdx);
            if (tag == 0xa2) {
              ntlmAuthBytes = readTlvVal(val, new int[] {0});
            } else if (tag == 0xa3) {
              spnegoMicBytes = readTlvVal(val, new int[] {0});
            }
          }
          if (ntlmAuthBytes == null) {
            return;
          }
          if ((opts.requestSpnegoMic || opts.useAlternateSupportedMechOid)
              && spnegoMicBytes == null) {
            return;
          }
        }

        if (opts.hangBeforeStep4Millis > 0) {
          Thread.sleep(Duration.ofMillis(opts.hangBeforeStep4Millis));
          return;
        }

        if (ntlmAuthBytes.length < 88) {
          return;
        }
        ByteBuffer authBuf = ByteBuffer.wrap(ntlmAuthBytes).order(ByteOrder.LITTLE_ENDIAN);
        byte[] ntResp = readNtlmSecBuf(ntlmAuthBytes, authBuf, 20);
        String domain = new String(readNtlmSecBuf(ntlmAuthBytes, authBuf, 28), UTF_16LE);
        String user = new String(readNtlmSecBuf(ntlmAuthBytes, authBuf, 36), UTF_16LE);
        byte[] encKey = readNtlmSecBuf(ntlmAuthBytes, authBuf, 52);

        if (opts.expectedDomain != null && !domain.equals(opts.expectedDomain)) {
          return;
        }

        if (opts.includeChallengeAvFlags
            && !avPairsContain(ntResp, 0x0006, new byte[] {0x03, 0x00, 0x00, 0x00})) {
          return;
        }

        if (opts.injectServerTargetName != null
            && avPairsContain(ntResp, 0x0009, opts.injectServerTargetName.getBytes(UTF_16LE))) {
          return;
        }

        if (opts.requireEpaChannelBindings) {
          byte[] expectedCbt = computeExpectedCbt(opts.identity.certDer, opts.expectedCbtDigestAlg);
          if (!avPairsContain(ntResp, 0x000a, expectedCbt)
              || !avPairsContain(
                  ntResp, 0x0009, ("TERMSRV/" + opts.expectedTargetHost).getBytes(UTF_16LE))) {
            return;
          }
        }

        if (opts.errorCodes.containsKey(user)) {
          int code = opts.errorCodes.get(user);
          byte[] codeBytes = ByteBuffer.allocate(5).put((byte) 0).putInt(code).array();
          byte[] errTs =
              testDerTlv(
                  0x30,
                  concat(
                      testDerTlv(0xa0, testDerInt(opts.version)),
                      testDerTlv(0xa4, testDerTlv(0x02, codeBytes))));
          out.write(errTs);
          out.flush();
          return;
        }

        String wantPass = opts.acceptAnyCredentials ? "invalid" : opts.validCredentials.get(user);
        if (wantPass == null || ntResp.length < 16) {
          return;
        }
        byte[] ntHash = testMd4(wantPass.getBytes(UTF_16LE));
        byte[] rk =
            testHmacMd5(ntHash, (user.toUpperCase(Locale.ROOT) + domain).getBytes(UTF_16LE));
        byte[] ntProof = Arrays.copyOf(ntResp, 16);
        byte[] blob = Arrays.copyOfRange(ntResp, 16, ntResp.length);
        if (!opts.acceptAnyCredentials) {
          byte[] wantProof = testHmacMd5(rk, srvChal, blob);
          if (!MessageDigest.isEqual(ntProof, wantProof)) {
            return;
          }
        }

        byte[] sbk = testHmacMd5(rk, ntProof);
        byte[] expKey =
            opts.noKeyExch
                ? sbk
                : testRc4Xor(sbk, encKey, new int[2], new byte[256], /* init= */ true);

        // C21: Independently verify 16-byte NTLMv2 MIC at offset 72..88.
        byte[] gotMic = Arrays.copyOfRange(ntlmAuthBytes, 72, 88);
        byte[] authZeroMic = Arrays.copyOf(ntlmAuthBytes, ntlmAuthBytes.length);
        Arrays.fill(authZeroMic, 72, 88, (byte) 0);
        byte[] wantMic = testHmacMd5(expKey, step1RawNtlm, chalBytes, authZeroMic);
        if (!MessageDigest.isEqual(gotMic, wantMic)) {
          return;
        }

        byte[] cSign =
            testMd5(
                expKey,
                "session key to client-to-server signing key magic constant\0".getBytes(US_ASCII));
        byte[] cSeal =
            testMd5(
                expKey,
                "session key to client-to-server sealing key magic constant\0".getBytes(US_ASCII));

        // C7: Verify SPNEGO mechListMIC when requested.
        if (spnegoMicBytes != null) {
          byte[] mac = Arrays.copyOf(testHmacMd5(cSign, new byte[4], spnegoMechListDer), 8);
          byte[] chk =
              opts.noKeyExch
                  ? mac
                  : testRc4Xor(cSeal, mac, new int[2], new byte[256], /* init= */ true);
          ByteBuffer wantSpnegoMic = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN);
          wantSpnegoMic.putInt(1).put(chk).putInt(0);
          if (!MessageDigest.isEqual(spnegoMicBytes, wantSpnegoMic.array())) {
            return;
          }
        }

        // C8: Optional intermediate SPNEGO accept-completed round-trip before pubKeyAuth.
        byte[] clientPubKeyAuth = parsed.pubKeyAuth;
        byte[] clientNonce = parsed.clientNonce;
        if (opts.sendAcceptCompletedRoundTrip) {
          byte[] acceptCompleted =
              testDerTlv(
                  0xa1, testDerTlv(0x30, testDerTlv(0xa0, testDerTlv(0x0a, new byte[] {0x00}))));
          byte[] interNego = testDerTlv(0x30, testDerTlv(0xa0, testDerTlv(0x04, acceptCompleted)));
          byte[] interTs =
              testDerTlv(
                  0x30,
                  concat(
                      testDerTlv(0xa0, testDerInt(opts.version)),
                      testDerTlv(0xa1, testDerTlv(0x30, interNego))));
          out.write(interTs);
          out.flush();

          ParsedClientAuth followUp = parseClientTsAuth(testReadDer(in));
          if (followUp.version != 6 || followUp.authMsg != null) {
            return;
          }
          clientPubKeyAuth = followUp.pubKeyAuth;
          clientNonce = followUp.clientNonce;
        }

        // C21: Independently unseal and verify client pubKeyAuth (tag 0xa3) with fresh RC4.
        int effVer = Math.min(opts.version, 6);
        if (clientPubKeyAuth == null || clientPubKeyAuth.length < 16) {
          return;
        }
        int[] cIj = new int[2];
        byte[] cSt = new byte[256];
        byte[] clientCipher = Arrays.copyOfRange(clientPubKeyAuth, 16, clientPubKeyAuth.length);
        byte[] clientPlain = testRc4Xor(cSeal, clientCipher, cIj, cSt, /* init= */ true);
        byte[] wantClientMac = Arrays.copyOf(testHmacMd5(cSign, new byte[4], clientPlain), 8);
        byte[] wantClientChk =
            opts.noKeyExch
                ? wantClientMac
                : testRc4Xor(cSeal, wantClientMac, cIj, cSt, /* init= */ false);
        ByteBuffer wantClientSig = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN);
        wantClientSig.putInt(1).put(wantClientChk).putInt(0);
        if (!MessageDigest.isEqual(Arrays.copyOf(clientPubKeyAuth, 16), wantClientSig.array())) {
          return;
        }
        byte[] expectedClientPlain =
            effVer >= 5
                ? testSha256(
                    "CredSSP Client-To-Server Binding Hash\0".getBytes(US_ASCII),
                    clientNonce,
                    opts.identity.subjectPublicKey)
                : opts.identity.subjectPublicKey;
        if (!MessageDigest.isEqual(clientPlain, expectedClientPlain)) {
          return;
        }

        byte[] sSign =
            testMd5(
                expKey,
                "session key to server-to-client signing key magic constant\0".getBytes(US_ASCII));
        byte[] sSeal =
            testMd5(
                expKey,
                "session key to server-to-client sealing key magic constant\0".getBytes(US_ASCII));
        int[] sIj = new int[2];
        byte[] sSt = new byte[256];

        byte[] respPlain;
        if (effVer >= 5) {
          respPlain =
              testSha256(
                  "CredSSP Server-To-Client Binding Hash\0".getBytes(US_ASCII),
                  clientNonce,
                  opts.identity.subjectPublicKey);
        } else {
          respPlain =
              Arrays.copyOf(opts.identity.subjectPublicKey, opts.identity.subjectPublicKey.length);
          respPlain[0] = (byte) (respPlain[0] + 1);
        }
        if (opts.tamperPubKey) {
          respPlain[0] ^= (byte) 0xff;
        }
        byte[] ct = testRc4Xor(sSeal, respPlain, sIj, sSt, /* init= */ true);
        byte[] mac = Arrays.copyOf(testHmacMd5(sSign, new byte[4], respPlain), 8);
        byte[] chk = opts.noKeyExch ? mac : testRc4Xor(sSeal, mac, sIj, sSt, /* init= */ false);
        if (opts.tamperMac) {
          chk[0] ^= (byte) 0xff;
        }
        ByteBuffer sealed = ByteBuffer.allocate(16 + ct.length).order(ByteOrder.LITTLE_ENDIAN);
        sealed.putInt(1).put(chk).putInt(0).put(ct);

        byte[] okTs =
            testDerTlv(
                0x30,
                concat(
                    testDerTlv(0xa0, testDerInt(opts.version)),
                    testDerTlv(0xa3, testDerTlv(0x04, sealed.array()))));
        out.write(okTs);
        out.flush();
      }
    });
  }

  private ServerSocket startFakeNonNlaTlsServer(
      NonNlaMode mode, ImmutableMap<String, String> validCredentials) throws IOException {
    return startFakeNonNlaTlsServer(mode, validCredentials, /* advertiseChannel1005= */ true, null);
  }

  private ServerSocket startFakeNonNlaTlsServer(
      NonNlaMode mode,
      ImmutableMap<String, String> validCredentials,
      boolean advertiseChannel1005,
      AtomicBoolean joinedExpectedIoChannel)
      throws IOException {
    int expectedIoChannel = advertiseChannel1005 ? NON_DEFAULT_IO_CHANNEL : 1003;
    return startRawServer(raw -> {
      readClientX224ConnReq(raw.getInputStream());
      sendX224Confirm(raw.getOutputStream(), 0x02, 0x01); // PROTOCOL_SSL
      try (SSLSocket ssl =
          (SSLSocket)
              defaultIdentity
                  .sslContext
                  .getSocketFactory()
                  .createSocket(raw, LOOPBACK_HOST, raw.getPort(), true)) {
        ssl.setUseClientMode(false);
        ssl.startHandshake();
        InputStream in = ssl.getInputStream();
        OutputStream out = ssl.getOutputStream();

        readTpkt(in); // MCS Connect-Initial
        if (advertiseChannel1005) {
          writeX224Data(
              out, new byte[] {0x7f, 0x66, 0x08, 0x03, 0x0c, 0x08, 0x00, (byte) 0xed, 0x03, 0, 0});
        } else {
          writeX224Data(out, new byte[] {0x7f, 0x66, 0x02, 0x00, 0x00});
        }
        readTpkt(in); // Erect Domain
        readTpkt(in); // Attach User
        writeX224Data(out, new byte[] {0x2e, 0x00, 0x00, 0x03});

        int secondJoinedChannel = -1;
        for (int i = 0; i < 2; i++) {
          byte[] cj = readTpkt(in);
          int ch = ((cj[6] & 0xff) << 8) | (cj[7] & 0xff);
          if (i == 1) {
            secondJoinedChannel = ch;
          }
          ByteBuffer cjc = ByteBuffer.allocate(8).order(ByteOrder.BIG_ENDIAN);
          cjc.put((byte) 0x3e)
              .put((byte) 0x00)
              .putShort((short) 0x0003)
              .putShort((short) ch)
              .putShort((short) ch);
          writeX224Data(out, cjc.array());
        }
        if (secondJoinedChannel != expectedIoChannel) {
          return;
        }
        if (joinedExpectedIoChannel != null) {
          joinedExpectedIoChannel.set(true);
        }

        byte[] infoBody = readTpkt(in);
        int infoChan = ((infoBody[6] & 0xff) << 8) | (infoBody[7] & 0xff);
        if (infoChan != expectedIoChannel) {
          return;
        }
        int off = 9 + ((infoBody[9] & 0x80) != 0 ? 2 : 1);
        ByteBuffer rdpInfo =
            ByteBuffer.wrap(infoBody, off, infoBody.length - off).order(ByteOrder.LITTLE_ENDIAN);
        int cbDom = rdpInfo.getShort(off + 12) & 0xffff;
        int cbUsr = rdpInfo.getShort(off + 14) & 0xffff;
        int cbPwd = rdpInfo.getShort(off + 16) & 0xffff;
        int cur = off + 22 + cbDom + 2;
        String user = new String(infoBody, cur, cbUsr, UTF_16LE);
        cur += cbUsr + 2;
        String pass = new String(infoBody, cur, cbPwd, UTF_16LE);

        if (mode == NonNlaMode.DISCONNECT_ULTIMATUM_PRE_DEMAND) {
          writeX224Data(out, new byte[] {0x21, (byte) 0x80});
          return;
        }
        if (mode == NonNlaMode.XRDP_LICENSE_REQUEST) {
          sendMcsIndication(
              out, expectedIoChannel, new byte[] {(byte) 0x80, 0, 0, 0, 0x01, 0x02, 0x10, 0x00});
          return;
        }

        sendMcsIndication(
            out,
            expectedIoChannel,
            new byte[] {(byte) 0x80, 0, 0, 0, (byte) 0xff, 0x03, 0x10, 0x00, 0x07, 0, 0, 0});
        ByteBuffer da = ByteBuffer.allocate(140).order(ByteOrder.LITTLE_ENDIAN);
        da.putShort((short) 140).putShort((short) 0x0011).putShort((short) 1002).putInt(0x103ec);
        sendMcsIndication(out, expectedIoChannel, da.array());

        for (int i = 0; i < 5; i++) {
          readTpkt(in);
        }

        ByteBuffer fontMap = ByteBuffer.allocate(18).order(ByteOrder.LITTLE_ENDIAN);
        fontMap
            .putShort((short) 18)
            .putShort((short) 0x0017)
            .putShort((short) 1002)
            .putInt(0x103ec);
        fontMap.put(14, (byte) 0x28);
        sendMcsIndication(out, expectedIoChannel, fontMap.array());

        switch (mode) {
          case INLINE_AUTH -> {
            if (pass.equals(validCredentials.get(user))) {
              out.write(new byte[] {0x00, 0x06, 0x01, 0x00, 0x00, 0x00});
              out.flush();
              Thread.sleep(Duration.ofMillis(250));
            }
          }
          case NO_AUTH_SAVE_SESSION_INFO -> {
            sendSaveSessionInfo(out, expectedIoChannel, 0x02, null);
          }
          case LOGIN_SCREEN_GREETER -> {
            out.write(new byte[] {0x00, 0x06, 0x01, 0x00, 0x00, 0x00});
            out.flush();
            Thread.sleep(Duration.ofMillis(250));
          }
          case FASTPATH_THEN_SAVE_SESSION_INFO -> {
            out.write(new byte[] {0x00, (byte) 0x80, 0x07, 0x01, 0x00, 0x00, 0x00});
            sendSaveSessionInfo(out, expectedIoChannel, 0x02, null);
          }
          case FASTPATH_THEN_LOGON_ERROR_ON_BAD_CREDS -> {
            out.write(new byte[] {0x00, 0x06, 0x01, 0x00, 0x00, 0x00});
            out.flush();
            if (!pass.equals(validCredentials.get(user))) {
              sendErrorInfo(out, expectedIoChannel, 0x00000009);
            } else {
              Thread.sleep(Duration.ofMillis(250));
            }
          }
          case SLOWPATH_UPDATE_DELAYED_CLOSE -> {
            ByteBuffer upd = ByteBuffer.allocate(20).order(ByteOrder.LITTLE_ENDIAN);
            upd.putShort((short) 20)
                .putShort((short) 0x0017)
                .putShort((short) 1002)
                .putInt(0x103ec);
            upd.put(14, (byte) 0x02); // PDU_TYPE2_UPDATE
            sendMcsIndication(out, expectedIoChannel, upd.array());
            Thread.sleep(Duration.ofMillis(1200));
          }
          case FASTPATH_UPDATE_DELAYED_CLOSE -> {
            out.write(new byte[] {0x00, 0x03, 0x01});
            out.flush();
            Thread.sleep(Duration.ofMillis(1200));
          }
          case FASTPATH_IMMEDIATE_EOF -> {
            out.write(new byte[] {0x00, 0x06, 0x01, 0x00, 0x00, 0x00});
            out.flush();
          }
          case SLOWPATH_IMMEDIATE_EOF -> {
            ByteBuffer upd = ByteBuffer.allocate(20).order(ByteOrder.LITTLE_ENDIAN);
            upd.putShort((short) 20)
                .putShort((short) 0x0017)
                .putShort((short) 1002)
                .putInt(0x103ec);
            upd.put(14, (byte) 0x02);
            sendMcsIndication(out, expectedIoChannel, upd.array());
          }
          case LOGON_EXTENDED_ERROR_BIT -> {
            sendSaveSessionInfo(out, expectedIoChannel, 0x03, 0x02);
          }
          case LOGON_EXTENDED_COOKIE_AND_ERROR_BITS -> {
            sendSaveSessionInfo(out, expectedIoChannel, 0x03, 0x03);
          }
          case LOGON_EXTENDED_COOKIE_ONLY -> {
            sendSaveSessionInfo(out, expectedIoChannel, 0x03, 0x01);
          }
          case NON_LOGON_SAVE_SESSION_THEN_TIMEOUT -> {
            // Send truncated extended (24B < 28B), extended with 0x00, and non-logon 0x04,
            // then stay open past timeout so client returns UNSUPPORTED.
            ByteBuffer trunc = ByteBuffer.allocate(24).order(ByteOrder.LITTLE_ENDIAN);
            trunc
                .putShort((short) 24)
                .putShort((short) 0x0017)
                .putShort((short) 1002)
                .putInt(0x103ec);
            trunc.put(14, (byte) 0x26);
            trunc.putInt(18, 0x03);
            sendMcsIndication(out, expectedIoChannel, trunc.array());
            sendSaveSessionInfo(out, expectedIoChannel, 0x03, 0x00);
            sendSaveSessionInfo(out, expectedIoChannel, 0x04, null);
            Thread.sleep(Duration.ofMillis(2500));
          }
          case ZERO_ERROR_INFO_THEN_SAVE_SESSION -> {
            sendErrorInfo(out, expectedIoChannel, 0);
            sendSaveSessionInfo(out, expectedIoChannel, 0x00, null);
          }
          case DISCONNECT_ULTIMATUM_POST_ACTIVATION -> {
            writeX224Data(out, new byte[] {0x21, (byte) 0x80});
          }
          case DEACTIVATE_ALL_POST_ACTIVATION -> {
            ByteBuffer deact = ByteBuffer.allocate(10).order(ByteOrder.LITTLE_ENDIAN);
            deact
                .putShort((short) 10)
                .putShort((short) 0x0016) // PDU_TYPE_DEACTIVATE_ALL (0x06)
                .putShort((short) 1002)
                .putInt(0x103ec);
            sendMcsIndication(out, expectedIoChannel, deact.array());
          }
          case MALFORMED_FASTPATH_2B -> {
            out.write(new byte[] {0x00, 0x02});
            out.flush();
          }
          case MALFORMED_FASTPATH_3B -> {
            out.write(new byte[] {0x00, (byte) 0x80, 0x03});
            out.flush();
          }
          case XRDP_LICENSE_REQUEST, DISCONNECT_ULTIMATUM_PRE_DEMAND -> {}
        }
      }
    });
  }

  private static void sendSaveSessionInfo(
      OutputStream out, int ioChannel, int infoType, Integer extendedFieldsPresent)
      throws IOException {
    int size = extendedFieldsPresent == null ? 22 : 28;
    ByteBuffer ssi = ByteBuffer.allocate(size).order(ByteOrder.LITTLE_ENDIAN);
    ssi.putShort((short) size).putShort((short) 0x0017).putShort((short) 1002).putInt(0x103ec);
    ssi.put(14, (byte) 0x26);
    ssi.putInt(18, infoType);
    if (extendedFieldsPresent != null) {
      ssi.putShort(22, (short) 6);
      ssi.putInt(24, extendedFieldsPresent);
    }
    sendMcsIndication(out, ioChannel, ssi.array());
  }

  private static void sendErrorInfo(OutputStream out, int ioChannel, int errorInfo)
      throws IOException {
    ByteBuffer errPdu = ByteBuffer.allocate(22).order(ByteOrder.LITTLE_ENDIAN);
    errPdu.putShort((short) 22).putShort((short) 0x0017).putShort((short) 1002).putInt(0x103ec);
    errPdu.put(14, (byte) 0x2f);
    errPdu.putInt(18, errorInfo);
    sendMcsIndication(out, ioChannel, errPdu.array());
  }

  // --- Independent test-only crypto, ASN.1 DER, and framing helpers ---

  private static byte[] testReadExact(InputStream in, int n) throws IOException {
    byte[] b = new byte[n];
    int p = 0;
    while (p < n) {
      int r = in.read(b, p, n - p);
      if (r < 0) {
        throw new EOFException("EOF");
      }
      p += r;
    }
    return b;
  }

  @CanIgnoreReturnValue
  private static byte[] readTpkt(InputStream in) throws IOException {
    byte[] hdr = testReadExact(in, 4);
    int len = ((hdr[2] & 0xff) << 8) | (hdr[3] & 0xff);
    return testReadExact(in, len - 4);
  }

  @CanIgnoreReturnValue
  private static byte[] testReadDer(InputStream in) throws IOException {
    byte[] h = testReadExact(in, 2);
    int l0 = h[1] & 0xff;
    if (l0 < 0x80) {
      return concat(h, testReadExact(in, l0));
    }
    int nb = l0 & 0x7f;
    byte[] ex = testReadExact(in, nb);
    int len = 0;
    for (byte b : ex) {
      len = (len << 8) | (b & 0xff);
    }
    return concat(h, ex, testReadExact(in, len));
  }

  private static void readClientX224ConnReq(InputStream in) throws IOException {
    byte[] hdr = testReadExact(in, 4);
    if ((hdr[0] & 0xff) != 0x03 || (hdr[1] & 0xff) != 0x00) {
      throw new IOException("Invalid TPKT header");
    }
    int len = ((hdr[2] & 0xff) << 8) | (hdr[3] & 0xff);
    byte[] body = testReadExact(in, len - 4);
    if (body.length < 15 || (body[0] & 0xff) + 1 != body.length || (body[1] & 0xf0) != 0xe0) {
      throw new IOException("Invalid X.224 CR TPDU");
    }
    int negOff = body.length - 8;
    int negType = body[negOff] & 0xff;
    int negLen = (body[negOff + 2] & 0xff) | ((body[negOff + 3] & 0xff) << 8);
    int reqProto = ByteBuffer.wrap(body, negOff + 4, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
    if (negType != 0x01 || negLen != 8 || reqProto == 0) {
      throw new IOException("Missing or invalid RDP_NEG_REQ");
    }
  }

  private static void sendX224Confirm(OutputStream out, int respType, int protocol)
      throws IOException {
    ByteBuffer pkt = ByteBuffer.allocate(19).order(ByteOrder.BIG_ENDIAN);
    pkt.put((byte) 0x03).put((byte) 0x00).putShort((short) 19);
    pkt.put((byte) 14).put((byte) 0xd0).put(new byte[5]);
    ByteBuffer neg = ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN);
    neg.put((byte) respType).put((byte) 0).putShort((short) 8).putInt(protocol);
    pkt.put(neg.array());
    out.write(pkt.array());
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

  private static void sendMcsIndication(OutputStream out, int ioChannel, byte[] payload)
      throws IOException {
    byte[] perLen =
        payload.length < 0x80
            ? new byte[] {(byte) payload.length}
            : new byte[] {(byte) (0x80 | (payload.length >> 8)), (byte) payload.length};
    ByteBuffer b =
        ByteBuffer.allocate(6 + perLen.length + payload.length).order(ByteOrder.BIG_ENDIAN);
    b.put((byte) 0x68)
        .putShort((short) 1)
        .putShort((short) ioChannel)
        .put((byte) 0x70)
        .put(perLen)
        .put(payload);
    writeX224Data(out, b.array());
  }

  private static byte[] readNtlmSecBuf(byte[] full, ByteBuffer buf, int secBufOffset) {
    int len = buf.getShort(secBufOffset) & 0xffff;
    int off = buf.getInt(secBufOffset + 4);
    return Arrays.copyOfRange(full, off, off + len);
  }

  private static final class ParsedClientAuth {
    int version;
    byte[] authMsg;
    byte[] pubKeyAuth;
    byte[] clientNonce;
  }

  private static ParsedClientAuth parseClientTsAuth(byte[] raw) {
    ParsedClientAuth out = new ParsedClientAuth();
    int[] idx = {0};
    byte[] body = readTlvVal(raw, idx);
    int[] bIdx = {0};
    while (bIdx[0] < body.length) {
      int tag = body[bIdx[0]] & 0xff;
      byte[] v = readTlvVal(body, bIdx);
      switch (tag) {
        case 0xa0 -> {
          byte[] iv = readTlvVal(v, new int[] {0});
          out.version = iv[0] & 0xff;
        }
        case 0xa1 -> {
          byte[] seq = readTlvVal(v, new int[] {0});
          byte[] item = readTlvVal(seq, new int[] {0});
          byte[] c0 = readTlvVal(item, new int[] {0});
          out.authMsg = readTlvVal(c0, new int[] {0});
        }
        case 0xa3 -> out.pubKeyAuth = readTlvVal(v, new int[] {0});
        case 0xa5 -> out.clientNonce = readTlvVal(v, new int[] {0});
        default -> {}
      }
    }
    return out;
  }

  private static byte[] extractSpnegoInitNtlmToken(byte[] spnegoApp) {
    int[] p0 = {0};
    byte[] appBody = readTlvVal(spnegoApp, p0);
    int[] p1 = {0};
    readTlvVal(appBody, p1); // Skip SPNEGO OID
    byte[] negInitCtx = readTlvVal(appBody, p1);
    byte[] negInitSeq = readTlvVal(negInitCtx, new int[] {0});
    int[] sIdx = {0};
    while (sIdx[0] < negInitSeq.length) {
      int tag = negInitSeq[sIdx[0]] & 0xff;
      byte[] val = readTlvVal(negInitSeq, sIdx);
      if (tag == 0xa2) {
        return readTlvVal(val, new int[] {0});
      }
    }
    return new byte[0];
  }

  @CanIgnoreReturnValue
  private static byte[] readTlvVal(byte[] data, int[] pos) {
    int off = pos[0] + 1;
    int l0 = data[off++] & 0xff;
    int len;
    if (l0 < 0x80) {
      len = l0;
    } else {
      int n = l0 & 0x7f;
      len = 0;
      for (int i = 0; i < n; i++) {
        len = (len << 8) | (data[off++] & 0xff);
      }
    }
    pos[0] = off + len;
    return Arrays.copyOfRange(data, off, off + len);
  }

  private static byte[] testDerTlv(int tag, byte[] v) {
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

  private static byte[] testDerInt(int value) {
    return testDerTlv(0x02, new byte[] {(byte) value});
  }

  private static byte[] computeExpectedCbt(byte[] certDer, String digestAlg)
      throws GeneralSecurityException {
    byte[] certHash = MessageDigest.getInstance(digestAlg).digest(certDer);
    byte[] prefix = "tls-server-end-point:".getBytes(US_ASCII);
    ByteBuffer gss = ByteBuffer.allocate(20).order(ByteOrder.LITTLE_ENDIAN);
    gss.position(16);
    gss.putInt(prefix.length + certHash.length);
    return testMd5(gss.array(), prefix, certHash);
  }

  private static byte[] testMd5(byte[]... parts) throws GeneralSecurityException {
    return testDigest("MD5", parts);
  }

  private static byte[] testSha256(byte[]... parts) throws GeneralSecurityException {
    return testDigest("SHA-256", parts);
  }

  private static byte[] testDigest(String alg, byte[]... parts) throws GeneralSecurityException {
    MessageDigest md = MessageDigest.getInstance(alg);
    for (byte[] p : parts) {
      md.update(p);
    }
    return md.digest();
  }

  private static byte[] testHmacMd5(byte[] key, byte[]... parts) throws GeneralSecurityException {
    Mac mac = Mac.getInstance("HmacMD5");
    mac.init(new SecretKeySpec(key, "HmacMD5"));
    for (byte[] p : parts) {
      mac.update(p);
    }
    return mac.doFinal();
  }

  private static byte[] testMd4(byte[] data) {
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

  private static byte[] testRc4Xor(byte[] key, byte[] src, int[] ij, byte[] st, boolean init) {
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

  private static byte[] concat(byte[]... arrays) {
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    for (byte[] a : arrays) {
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

  private static final class GeneratedTlsIdentity {
    final SSLContext sslContext;
    final X509Certificate certificate;
    final byte[] certDer;
    final byte[] subjectPublicKey;

    GeneratedTlsIdentity(
        SSLContext sslContext,
        X509Certificate certificate,
        byte[] certDer,
        byte[] subjectPublicKey) {
      this.sslContext = sslContext;
      this.certificate = certificate;
      this.certDer = certDer;
      this.subjectPublicKey = subjectPublicKey;
    }
  }

  private static GeneratedTlsIdentity generateSelfSignedEcIdentity(
      String curveName, String jcaSigAlg, byte[] sigAlgOid, boolean includeV3ExplicitVersion)
      throws Exception {
    KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
    kpg.initialize(new ECGenParameterSpec(curveName));
    KeyPair kp = kpg.generateKeyPair();

    byte[] sigAlg = testDerTlv(0x30, testDerTlv(0x06, sigAlgOid));
    byte[] cnAttr =
        testDerTlv(
            0x31,
            testDerTlv(
                0x30,
                concat(
                    testDerTlv(0x06, new byte[] {0x55, 0x04, 0x03}),
                    testDerTlv(0x0c, "rdp-test.local".getBytes(US_ASCII)))));
    byte[] dn = testDerTlv(0x30, cnAttr);
    byte[] validity =
        testDerTlv(
            0x30,
            concat(
                testDerTlv(0x17, "250101000000Z".getBytes(US_ASCII)),
                testDerTlv(0x17, "350101000000Z".getBytes(US_ASCII))));
    byte[] spki = kp.getPublic().getEncoded();

    byte[] tbsBody =
        includeV3ExplicitVersion
            ? concat(testDerTlv(0xa0, testDerInt(2)), testDerInt(1), sigAlg, dn, validity, dn, spki)
            : concat(testDerInt(1), sigAlg, dn, validity, dn, spki);
    byte[] tbs = testDerTlv(0x30, tbsBody);

    Signature signer = Signature.getInstance(jcaSigAlg);
    signer.initSign(kp.getPrivate());
    signer.update(tbs);
    byte[] sigBytes = signer.sign();
    byte[] sigBitString = new byte[1 + sigBytes.length];
    System.arraycopy(sigBytes, 0, sigBitString, 1, sigBytes.length);

    byte[] certDer = testDerTlv(0x30, concat(tbs, sigAlg, testDerTlv(0x03, sigBitString)));

    X509Certificate cert =
        (X509Certificate)
            CertificateFactory.getInstance("X.509")
                .generateCertificate(new ByteArrayInputStream(certDer));

    char[] ksPass = "testpass".toCharArray();
    KeyStore ks = KeyStore.getInstance("PKCS12");
    ks.load(null, ksPass);
    ks.setKeyEntry("server", kp.getPrivate(), ksPass, new Certificate[] {cert});

    KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
    kmf.init(ks, ksPass);

    SSLContext ctx = SSLContext.getInstance("TLS");
    ctx.init(kmf.getKeyManagers(), null, new SecureRandom());

    // Extract SubjectPublicKey BIT STRING payload directly from SubjectPublicKeyInfo DER without
    // calling production RdpNtlmCredSsp.extractSubjectPublicKey.
    int[] p0 = {0};
    byte[] spkiSeq = readTlvVal(spki, p0);
    int[] p1 = {0};
    readTlvVal(spkiSeq, p1);
    byte[] bitString = readTlvVal(spkiSeq, p1);
    byte[] rawPubKey = Arrays.copyOfRange(bitString, 1, bitString.length);
    return new GeneratedTlsIdentity(ctx, cert, certDer, rawPubKey);
  }
}
